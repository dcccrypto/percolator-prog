// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
//! v22dev item 5 (dev-gate): the BETA GATE, driven through the REAL wrapper BPF built
//! `cargo build-sbf --features devnet,beta-gate` (copied to
//! `target/deploy/percolator_prog_beta_gate.so` by `scripts/ci-test.sh`; override with
//! `BETA_GATE_SO`) and the REAL v2.2 matcher (`V22_MATCHER_SO`, else
//! `../percolator-match/target/deploy/percolator_match.so`) in LiteSVM.
//!
//! Covers: tag 127 (gate init / limits / roles / guardian reduce-only) and its signers; tag 128
//! (allowlist role); the InitMarket gate; trader deposit allowlist + per-wallet + global caps
//! (net of withdrawals); Earn-style opens needing an allowlist entry; the protocol reduce-only
//! switch; the unset-OI-cap refusal; the gate's tighten-only staleness bound; and
//!
//!   `beta_exits_succeed_in_every_gate_state`: every exit -- reduce, close, withdraw, resolve
//!   claim (owner CloseResolved after ResolveMarket), force close (a stranger's CloseResolved
//!   after the force-close delay) and the permissionless stale resolve -- succeeds in every
//!   gate state (normal, reduce-only, delisted, wallet cap full, global cap full, oracle stale,
//!   side OI cap full, and all of them at once), WITHOUT passing any gate account.
use litesvm::LiteSVM;
use percolator::{SideV16, POS_SCALE};
use percolator_prog::{beta_gate_v22 as bg, ix::Instruction as ProgInstruction, state};
use solana_sdk::{
    account::Account,
    clock::Clock,
    compute_budget::ComputeBudgetInstruction,
    instruction::{AccountMeta, Instruction},
    program_option::COption,
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::Transaction,
};
use spl_token::state::{Account as TokenAccount, AccountState, Mint};
use std::path::PathBuf;

const MATCHER_CONTEXT_LEN: usize = 320;
const Q: i128 = POS_SCALE as i128;
const PRICE: u64 = 1_000_000;
const DEPOSIT: u128 = 1_000_000_000;

const E_UNAUTHORIZED: &str = "Custom(8)";
const E_STALE_OPEN: &str = "Custom(140)";
const E_NOT_ALLOWLISTED: &str = "Custom(141)";
const E_WALLET_CAP: &str = "Custom(142)";
const E_GLOBAL_CAP: &str = "Custom(143)";
const E_REDUCE_ONLY: &str = "Custom(144)";
const E_GATE_INVALID: &str = "Custom(145)";
const E_ADMIN_ONLY: &str = "Custom(146)";

fn gated_so() -> PathBuf {
    if let Some(p) = std::env::var_os("BETA_GATE_SO") {
        return PathBuf::from(p);
    }
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("target/deploy/percolator_prog_beta_gate.so");
    assert!(
        path.exists(),
        "gated BPF not found at {path:?}; cargo build-sbf --features devnet,beta-gate and copy it there"
    );
    path
}

fn matcher_path() -> PathBuf {
    if let Some(p) = std::env::var_os("V22_MATCHER_SO") {
        return PathBuf::from(p);
    }
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.push("percolator-match/target/deploy/percolator_match.so");
    assert!(path.exists(), "v2.2 matcher BPF not found at {path:?}");
    path
}

fn spl_token_program_path() -> PathBuf {
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let mut home = PathBuf::from(std::env::var_os("HOME").expect("HOME"));
            home.push(".cargo");
            home
        });
    let registry_src = cargo_home.join("registry/src");
    for registry in std::fs::read_dir(&registry_src).expect("registry/src") {
        let registry = registry.expect("registry entry").path();
        let candidate = registry.join("litesvm-0.1.0/src/spl/programs/spl_token-3.5.0.so");
        if candidate.exists() {
            return candidate;
        }
    }
    panic!("could not find LiteSVM SPL Token BPF under {registry_src:?}");
}

fn canonical_vault_ata(vault_authority: &Pubkey, mint: &Pubkey) -> Pubkey {
    let ata_program: Pubkey = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
        .parse()
        .unwrap();
    Pubkey::find_program_address(
        &[vault_authority.as_ref(), spl_token::ID.as_ref(), mint.as_ref()],
        &ata_program,
    )
    .0
}

fn make_mint_data() -> Vec<u8> {
    let mut data = vec![0u8; Mint::LEN];
    Mint::pack(
        Mint {
            mint_authority: COption::None,
            supply: 0,
            decimals: 0,
            is_initialized: true,
            freeze_authority: COption::None,
        },
        &mut data,
    )
    .unwrap();
    data
}

fn make_token_data(mint: Pubkey, owner: Pubkey, amount: u64) -> Vec<u8> {
    let mut data = vec![0u8; TokenAccount::LEN];
    TokenAccount::pack(
        TokenAccount {
            mint,
            owner,
            amount,
            delegate: COption::None,
            state: AccountState::Initialized,
            is_native: COption::None,
            delegated_amount: 0,
            close_authority: COption::None,
        },
        &mut data,
    )
    .unwrap();
    data
}

fn assert_err(r: &Result<u64, String>, code: &str, what: &str) {
    match r {
        Err(e) => assert!(
            e.contains(&format!("InstructionError(2, {code})")),
            "{what}: expected {code}, got {e}"
        ),
        Ok(_) => panic!("{what}: expected {code}, got Ok"),
    }
}

fn gate_pda() -> Pubkey {
    Pubkey::find_program_address(&[bg::GATE_SEED], &percolator_prog::id()).0
}

fn entry_pda(wallet: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[bg::ENTRY_SEED, wallet.as_ref()], &percolator_prog::id()).0
}

struct Lp {
    account: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
}

struct Trader {
    kp: Keypair,
    portfolio: Pubkey,
}

struct Env {
    svm: LiteSVM,
    program_id: Pubkey,
    payer: Keypair,
    /// Market admin = gate admin = oracle authority.
    admin: Keypair,
    allowlister: Keypair,
    guardian: Keypair,
    market: Pubkey,
    mint: Pubkey,
    vault: Pubkey,
    vault_authority: Pubkey,
    matcher_program: Pubkey,
    upgrade_authority: Keypair,
    program_data: Pubkey,
    portfolio_account_len: usize,
}

#[derive(Clone, Copy)]
struct Limits {
    flags: u8,
    global_cap: u128,
    wallet_cap: u128,
    max_age: u64,
}

const DEFAULT_LIMITS: Limits = Limits {
    flags: 0,
    global_cap: 100 * DEPOSIT,
    wallet_cap: 2 * DEPOSIT,
    max_age: 0,
};

impl Env {
    /// LiteSVM with the gated wrapper, the matcher, SPL token, a ProgramData mock and the clock
    /// at slot 10,000. No gate, no market yet.
    fn bare() -> Self {
        let mut svm = LiteSVM::new();
        let program_id = percolator_prog::id();
        svm.add_program(program_id, &std::fs::read(gated_so()).expect("read gated BPF"));
        svm.add_program(
            spl_token::ID,
            &std::fs::read(spl_token_program_path()).expect("read token BPF"),
        );
        let matcher_program = Pubkey::new_unique();
        svm.add_program(
            matcher_program,
            &std::fs::read(matcher_path()).expect("read matcher BPF"),
        );
        let payer = Keypair::new();
        let admin = Keypair::new();
        let upgrade_authority = Keypair::new();
        let allowlister = Keypair::new();
        let guardian = Keypair::new();
        for k in [&payer, &admin, &upgrade_authority, &allowlister, &guardian] {
            svm.airdrop(&k.pubkey(), 100_000_000_000).unwrap();
        }
        let mut clock = svm.get_sysvar::<Clock>();
        clock.slot = 10_000;
        svm.set_sysvar::<Clock>(&clock);
        let (program_data, _) = Pubkey::find_program_address(
            &[program_id.as_ref()],
            &solana_sdk::bpf_loader_upgradeable::id(),
        );
        let mut pd = vec![0u8; 45];
        pd[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd[12] = 1;
        pd[13..45].copy_from_slice(upgrade_authority.pubkey().as_ref());
        svm.set_account(
            program_data,
            Account {
                lamports: 1_000_000_000,
                data: pd,
                owner: solana_sdk::bpf_loader_upgradeable::id(),
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        Self {
            svm,
            program_id,
            payer,
            admin,
            allowlister,
            guardian,
            market: Pubkey::default(),
            mint: Pubkey::new_unique(),
            vault: Pubkey::default(),
            vault_authority: Pubkey::default(),
            matcher_program,
            upgrade_authority,
            program_data,
            portfolio_account_len: state::portfolio_account_len_for_market_slots(1).unwrap(),
        }
    }

    /// Gate (default limits) + market (gate admin) + AUTH_MARK oracle + side OI cap + ext mode 1.
    fn gated() -> Self {
        let mut env = Self::bare();
        env.init_gate(DEFAULT_LIMITS).expect("init gate");
        env.init_market(true).expect("init market (gate admin)");
        env.configure_auth_mark().expect("configure auth mark");
        env.set_risk_limits(1_000 * POS_SCALE, 1);
        env
    }

    fn send_raw(&mut self, instruction: Instruction, signers: &[&Keypair]) -> Result<u64, String> {
        let mut all = vec![&self.payer];
        all.extend_from_slice(signers);
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &[
                ComputeBudgetInstruction::request_heap_frame(128 * 1024),
                ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
                instruction,
            ],
            Some(&self.payer.pubkey()),
            &all,
            self.svm.latest_blockhash(),
        );
        self.svm
            .send_transaction(tx)
            .map(|meta| meta.compute_units_consumed)
            .map_err(|e| format!("{e:?}"))
    }

    fn send(
        &mut self,
        ix: ProgInstruction,
        accounts: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<u64, String> {
        let instruction = Instruction {
            program_id: self.program_id,
            accounts,
            data: ix.encode(),
        };
        self.send_raw(instruction, signers)
    }

    fn slot(&self) -> u64 {
        self.svm.get_sysvar::<Clock>().slot
    }

    fn warp(&mut self, slot: u64) {
        let mut clock = self.svm.get_sysvar::<Clock>();
        clock.slot = slot;
        self.svm.set_sysvar::<Clock>(&clock);
    }

    // ── gate ────────────────────────────────────────────────────────────────────────────

    fn gate(&self) -> bg::BetaGate {
        let d = self.svm.get_account(&gate_pda()).expect("gate").data;
        bg::BetaGate::decode_body(&d[bg::HEADER_LEN..]).expect("valid gate")
    }

    fn entry(&self, wallet: &Pubkey) -> Option<bg::AllowEntry> {
        let d = self.svm.get_account(&entry_pda(wallet))?.data;
        if d.len() < bg::ENTRY_ACCOUNT_LEN {
            return None;
        }
        bg::AllowEntry::decode_body(&d[bg::HEADER_LEN..])
    }

    fn init_gate_as(&mut self, signer: &Keypair, l: Limits) -> Result<u64, String> {
        let (admin, allow, guard) = (
            self.admin.pubkey(),
            self.allowlister.pubkey(),
            self.guardian.pubkey(),
        );
        let pd = self.program_data;
        self.send(
            ProgInstruction::BetaGate {
                op: bg::OP_INIT,
                admin: admin.to_bytes(),
                allowlist_authority: allow.to_bytes(),
                guardian: guard.to_bytes(),
                flags: l.flags,
                global_deposit_cap_atoms: l.global_cap,
                default_wallet_cap_atoms: l.wallet_cap,
                max_open_oracle_age_slots: l.max_age,
            },
            vec![
                AccountMeta::new(signer.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(gate_pda(), false),
                AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
            ],
            &[signer],
        )
    }

    fn init_gate(&mut self, l: Limits) -> Result<u64, String> {
        let ua = self.upgrade_authority.insecure_clone();
        self.init_gate_as(&ua, l)
    }

    fn set_limits_as(&mut self, signer: &Keypair, l: Limits) -> Result<u64, String> {
        self.send(
            ProgInstruction::BetaGate {
                op: bg::OP_SET_LIMITS,
                admin: [0; 32],
                allowlist_authority: [0; 32],
                guardian: [0; 32],
                flags: l.flags,
                global_deposit_cap_atoms: l.global_cap,
                default_wallet_cap_atoms: l.wallet_cap,
                max_open_oracle_age_slots: l.max_age,
            },
            vec![
                AccountMeta::new_readonly(signer.pubkey(), true),
                AccountMeta::new(gate_pda(), false),
            ],
            &[signer],
        )
    }

    fn set_limits(&mut self, l: Limits) {
        let a = self.admin.insecure_clone();
        self.set_limits_as(&a, l).expect("admin sets limits");
    }

    fn current_limits(&self) -> Limits {
        let g = self.gate();
        Limits {
            flags: g.flags,
            global_cap: g.global_deposit_cap_atoms,
            wallet_cap: g.default_wallet_cap_atoms,
            max_age: g.max_open_oracle_age_slots,
        }
    }

    fn set_roles_as(
        &mut self,
        signer: &Keypair,
        admin: Pubkey,
        allow: Pubkey,
        guard: Pubkey,
    ) -> Result<u64, String> {
        self.send(
            ProgInstruction::BetaGate {
                op: bg::OP_SET_ROLES,
                admin: admin.to_bytes(),
                allowlist_authority: allow.to_bytes(),
                guardian: guard.to_bytes(),
                flags: 0,
                global_deposit_cap_atoms: 0,
                default_wallet_cap_atoms: 0,
                max_open_oracle_age_slots: 0,
            },
            vec![
                AccountMeta::new_readonly(signer.pubkey(), true),
                AccountMeta::new(gate_pda(), false),
            ],
            &[signer],
        )
    }

    fn reduce_only_on_as(&mut self, signer: &Keypair) -> Result<u64, String> {
        self.send(
            ProgInstruction::BetaGate {
                op: bg::OP_REDUCE_ONLY_ON,
                admin: [0; 32],
                allowlist_authority: [0; 32],
                guardian: [0; 32],
                flags: 0,
                global_deposit_cap_atoms: 0,
                default_wallet_cap_atoms: 0,
                max_open_oracle_age_slots: 0,
            },
            vec![
                AccountMeta::new_readonly(signer.pubkey(), true),
                AccountMeta::new(gate_pda(), false),
            ],
            &[signer],
        )
    }

    fn allow_as(
        &mut self,
        signer: &Keypair,
        wallet: &Pubkey,
        allowed: u8,
        cap: u128,
    ) -> Result<u64, String> {
        self.send(
            ProgInstruction::BetaAllowlist {
                wallet: wallet.to_bytes(),
                allowed,
                cap_atoms: cap,
            },
            vec![
                AccountMeta::new(signer.pubkey(), true),
                AccountMeta::new_readonly(gate_pda(), false),
                AccountMeta::new(entry_pda(wallet), false),
                AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
            ],
            &[signer],
        )
    }

    fn allow(&mut self, wallet: &Pubkey, allowed: u8, cap: u128) {
        let a = self.allowlister.insecure_clone();
        self.allow_as(&a, wallet, allowed, cap).expect("allowlist");
    }

    /// The trailing gate accounts a client appends: the gate, then each signer's entry.
    fn suffix(&self, signers: &[Pubkey], gate_writable: bool) -> Vec<AccountMeta> {
        let mut v = vec![if gate_writable {
            AccountMeta::new(gate_pda(), false)
        } else {
            AccountMeta::new_readonly(gate_pda(), false)
        }];
        for s in signers {
            v.push(if gate_writable {
                AccountMeta::new(entry_pda(s), false)
            } else {
                AccountMeta::new_readonly(entry_pda(s), false)
            });
        }
        v
    }

    // ── market ──────────────────────────────────────────────────────────────────────────

    fn init_market_as(&mut self, admin: &Keypair, with_gate: bool) -> Result<u64, String> {
        let program_id = self.program_id;
        let market_kp = Keypair::new();
        let market = market_kp.pubkey();
        let vault_authority =
            Pubkey::find_program_address(&[b"vault", market.as_ref()], &program_id).0;
        let vault = canonical_vault_ata(&vault_authority, &self.mint);
        let acct = |data: Vec<u8>, owner: Pubkey| Account {
            lamports: 1_000_000_000,
            data,
            owner,
            executable: false,
            rent_epoch: 0,
        };
        self.svm
            .set_account(self.mint, acct(make_mint_data(), spl_token::ID))
            .unwrap();
        self.svm
            .set_account(
                vault,
                acct(make_token_data(self.mint, vault_authority, 0), spl_token::ID),
            )
            .unwrap();
        self.svm
            .set_account(
                market,
                acct(
                    vec![0u8; state::market_account_len_for_capacity(1).unwrap()],
                    program_id,
                ),
            )
            .unwrap();
        let mut accounts = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market, true),
            AccountMeta::new_readonly(self.mint, false),
        ];
        if with_gate {
            accounts.push(AccountMeta::new_readonly(gate_pda(), false));
        }
        let r = self.send(
            ProgInstruction::InitMarket {
                max_portfolio_assets: 1,
                h_min: 0,
                h_max: 10,
                initial_price: PRICE,
                min_nonzero_mm_req: 1,
                min_nonzero_im_req: 2,
                maintenance_margin_bps: 10_000,
                initial_margin_bps: 10_000,
                max_trading_fee_bps: 10_000,
                trade_fee_base_bps: 0,
                liquidation_fee_bps: 0,
                liquidation_fee_cap: 0,
                min_liquidation_abs: 0,
                max_price_move_bps_per_slot: 10_000,
                max_accrual_dt_slots: 1,
                max_abs_funding_e9_per_slot: 0,
                min_funding_lifetime_slots: 1,
                max_account_b_settlement_chunks: 1,
                max_bankrupt_close_chunks: 1,
                max_bankrupt_close_lifetime_slots: 100,
                maintenance_fee_per_slot: 0,
            },
            accounts,
            &[admin, &market_kp],
        );
        if r.is_ok() {
            self.market = market;
            self.vault = vault;
            self.vault_authority = vault_authority;
        }
        r
    }

    fn init_market(&mut self, with_gate: bool) -> Result<u64, String> {
        let a = self.admin.insecure_clone();
        self.init_market_as(&a, with_gate)
    }

    fn market_id(&self) -> u64 {
        state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
            .3
    }

    fn seqs(&self) -> state::AssetControlSequencesV16 {
        state::read_asset_control_sequences(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
    }

    fn frontier(&self) -> u64 {
        state::read_asset_generation_frontier(&self.svm.get_account(&self.market).unwrap().data)
            .unwrap()
    }

    fn configure_auth_mark(&mut self) -> Result<u64, String> {
        let (now_slot, observation_sequence, market_id) =
            (self.slot(), self.seqs().oracle_observation + 1, self.market_id());
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::ConfigureAuthMark {
                asset_index: 0,
                market_id,
                now_slot,
                initial_mark_e6: PRICE,
                observation_sequence,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
    }

    fn push_auth_mark(&mut self) {
        let (now_slot, observation_sequence, market_id) =
            (self.slot(), self.seqs().oracle_observation + 1, self.market_id());
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::PushAuthMark {
                asset_index: 0,
                market_id,
                now_slot,
                mark_e6: PRICE,
                observation_sequence,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
        .expect("push auth mark");
    }

    fn last_good_oracle_slot(&self) -> u64 {
        state::read_asset_oracle_profile(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
            .last_good_oracle_slot
    }

    fn set_risk_limits(&mut self, side_oi_cap_q: u128, matcher_ext_mode: u8) {
        let ua = self.upgrade_authority.insecure_clone();
        let (pd, market) = (self.program_data, self.market);
        self.send(
            ProgInstruction::SetAssetRiskLimits {
                asset_index: 0,
                exec_band_bps: 0,
                lp_exposure_k_bps: 0,
                lp_floor_atoms: 0,
                side_oi_cap_q,
                matcher_ext_mode,
                max_requested_fee_bps: 0,
            },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(market, false),
            ],
            &[&ua],
        )
        .expect("tag 93");
    }

    fn configure_stale_resolve(&mut self, stale_slots: u64, force_close_delay_slots: u64) {
        let (fr, seq) = (self.frontier(), self.seqs().permissionless_resolve + 1);
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::ConfigurePermissionlessResolve {
                asset_generation_frontier: fr,
                stale_slots,
                force_close_delay_slots,
                policy_sequence: seq,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
        .expect("configure permissionless resolve");
    }

    fn resolve_market(&mut self) -> Result<u64, String> {
        let (fr, authority_epoch) = (self.frontier(), self.seqs().authority_epoch);
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::ResolveMarket {
                asset_generation_frontier: fr,
                authority_epoch,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
    }

    fn resolve_stale(&mut self) -> Result<u64, String> {
        let (now, m) = (self.slot(), self.market);
        self.send(
            ProgInstruction::ResolveStalePermissionless { now_slot: now },
            vec![AccountMeta::new(m, false)],
            &[],
        )
    }

    fn new_token(&mut self, owner: &Pubkey, amount: u64) -> Pubkey {
        let k = Pubkey::new_unique();
        self.svm
            .set_account(
                k,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(self.mint, *owner, amount),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        k
    }

    fn token(&self, k: &Pubkey) -> u64 {
        TokenAccount::unpack(&self.svm.get_account(k).unwrap().data)
            .unwrap()
            .amount
    }

    /// CloseResolved for `owner`'s portfolio; `signed` = the owner signs (claim), else a
    /// stranger submits it (force close). Returns what the owner's fresh token account got.
    fn close_resolved(&mut self, t: &Trader, signed: bool) -> Result<u64, String> {
        let owner = t.kp.pubkey();
        let dst = self.new_token(&owner, 0);
        let (m, v, va, p) = (self.market, self.vault, self.vault_authority, t.portfolio);
        let registry =
            Pubkey::find_program_address(&[b"nft_registry", m.as_ref()], &self.program_id).0;
        let kp = t.kp.insecure_clone();
        let signers: Vec<&Keypair> = if signed { vec![&kp] } else { vec![] };
        self.send(
            ProgInstruction::CloseResolved { fee_rate_per_slot: 0 },
            vec![
                if signed {
                    AccountMeta::new_readonly(owner, true)
                } else {
                    AccountMeta::new_readonly(owner, false)
                },
                AccountMeta::new(m, false),
                AccountMeta::new(p, false),
                AccountMeta::new(dst, false),
                AccountMeta::new(v, false),
                AccountMeta::new_readonly(va, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(registry, false),
            ],
            &signers,
        )?;
        Ok(self.token(&dst))
    }

    // ── portfolios / money ──────────────────────────────────────────────────────────────

    fn identity(&self, portfolio: Pubkey) -> (u64, u64, u64) {
        let data = self.svm.get_account(&portfolio).unwrap().data;
        (
            state::read_portfolio_id(&data).unwrap(),
            state::read_portfolio_matcher_sequence(&data).unwrap(),
            state::read_portfolio_position_epoch(&data).unwrap(),
        )
    }

    fn new_portfolio(&mut self, owner: &Keypair) -> Pubkey {
        let portfolio_kp = Keypair::new();
        let portfolio = portfolio_kp.pubkey();
        if self.svm.get_balance(&owner.pubkey()).unwrap_or(0) == 0 {
            self.svm.airdrop(&owner.pubkey(), 1_000_000_000).unwrap();
        }
        self.svm
            .set_account(
                portfolio,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; self.portfolio_account_len],
                    owner: self.program_id,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let m = self.market;
        self.send(
            ProgInstruction::InitPortfolio,
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, true),
            ],
            &[owner, &portfolio_kp],
        )
        .expect("init portfolio (never gated)");
        portfolio
    }

    fn deposit_with(
        &mut self,
        owner: &Keypair,
        portfolio: Pubkey,
        amount: u128,
        suffix: Vec<AccountMeta>,
    ) -> Result<u64, String> {
        let source = self.new_token(&owner.pubkey(), amount as u64);
        let (portfolio_id, expected_sequence, _) = self.identity(portfolio);
        let (market, vault) = (self.market, self.vault);
        let mut accounts = vec![
            AccountMeta::new(owner.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(portfolio, false),
            AccountMeta::new(source, false),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ];
        accounts.extend(suffix);
        self.send(
            ProgInstruction::Deposit {
                portfolio_id,
                expected_sequence,
                amount,
            },
            accounts,
            &[owner],
        )
    }

    fn deposit(&mut self, owner: &Keypair, portfolio: Pubkey, amount: u128) -> Result<u64, String> {
        let s = self.suffix(&[owner.pubkey()], true);
        self.deposit_with(owner, portfolio, amount, s)
    }

    fn withdraw(
        &mut self,
        t: &Trader,
        amount: u128,
        with_gate: bool,
    ) -> Result<u64, String> {
        let owner = t.kp.pubkey();
        let dest = self.new_token(&owner, 0);
        let (portfolio_id, expected_sequence, _) = self.identity(t.portfolio);
        let (market, vault, va) = (self.market, self.vault, self.vault_authority);
        let mut accounts = vec![
            AccountMeta::new(owner, true),
            AccountMeta::new(market, false),
            AccountMeta::new(t.portfolio, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(va, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ];
        if with_gate {
            accounts.extend(self.suffix(&[owner], true));
        }
        let kp = t.kp.insecure_clone();
        self.send(
            ProgInstruction::Withdraw {
                portfolio_id,
                expected_sequence,
                amount,
            },
            accounts,
            &[&kp],
        )?;
        assert_eq!(self.token(&dest) as u128, amount, "withdraw paid the amount");
        Ok(0)
    }

    /// An allowlisted trader with `DEPOSIT` in a fresh portfolio.
    fn trader(&mut self) -> Trader {
        let kp = Keypair::new();
        self.svm.airdrop(&kp.pubkey(), 1_000_000_000).unwrap();
        self.allow(&kp.pubkey(), 1, 0);
        let portfolio = self.new_portfolio(&kp);
        self.deposit(&kp, portfolio, DEPOSIT).expect("allowlisted deposit");
        Trader { kp, portfolio }
    }

    fn pos(&self, portfolio: Pubkey) -> i128 {
        let p = state::read_portfolio(&self.svm.get_account(&portfolio).unwrap().data).unwrap();
        p.legs
            .iter()
            .find(|l| l.active && l.asset_index == 0)
            .map(|l| match l.side {
                SideV16::Long => l.basis_pos_q.unsigned_abs() as i128,
                SideV16::Short => -(l.basis_pos_q.unsigned_abs() as i128),
            })
            .unwrap_or(0)
    }

    /// Kind-2 matcher LP (allowlisted owner), `DEPOSIT * 10` capital.
    fn lp(&mut self) -> Lp {
        let owner = Keypair::new();
        self.svm.airdrop(&owner.pubkey(), 1_000_000_000).unwrap();
        self.allow(&owner.pubkey(), 1, 100 * DEPOSIT);
        let account = self.new_portfolio(&owner);
        self.deposit(&owner, account, 10 * DEPOSIT).expect("LP deposit");
        let ctx = Pubkey::new_unique();
        let delegate = Pubkey::find_program_address(
            &[
                b"matcher",
                self.market.as_ref(),
                account.as_ref(),
                owner.pubkey().as_ref(),
                self.matcher_program.as_ref(),
                ctx.as_ref(),
            ],
            &self.program_id,
        )
        .0;
        self.svm
            .set_account(
                ctx,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; MATCHER_CONTEXT_LEN],
                    owner: self.matcher_program,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let (portfolio_id, expected_sequence, _) = self.identity(account);
        let frontier = self.frontier();
        let (mp, market) = (self.matcher_program, self.market);
        self.send(
            ProgInstruction::SetMatcherConfig {
                portfolio_id,
                expected_sequence,
                asset_generation_frontier: frontier,
                enabled: 1,
                trade_fee_cap_bps: 10_000,
                expiry_slot: u64::MAX,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new_readonly(market, false),
                AccountMeta::new(account, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new_readonly(ctx, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[&owner],
        )
        .expect("set matcher config");
        self.send(
            ProgInstruction::InitMatcherCtx {
                kind: 2,
                trading_fee_bps: 0,
                base_spread_bps: 0,
                max_total_bps: 100,
                impact_k_bps: 0,
                liquidity_notional_e6: 0,
                max_fill_abs: u128::MAX,
                max_inventory_abs: 0,
                fee_to_insurance_bps: 0,
                skew_spread_mult_bps: 0,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new_readonly(market, false),
                AccountMeta::new(account, false),
                AccountMeta::new(ctx, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[&owner],
        )
        .expect("init matcher ctx");
        Lp {
            account,
            ctx,
            delegate,
        }
    }

    fn trade_cpi_with(
        &mut self,
        t: &Trader,
        lp: &Lp,
        size_q: i128,
        suffix: Vec<AccountMeta>,
    ) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(t.portfolio);
        let (b_id, b_seq, b_epoch) = self.identity(lp.account);
        let market_id = self.market_id();
        let (mp, market) = (self.matcher_program, self.market);
        let mut accounts = vec![
            AccountMeta::new(t.kp.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(t.portfolio, false),
            AccountMeta::new(lp.account, false),
            AccountMeta::new_readonly(mp, false),
            AccountMeta::new(lp.ctx, false),
            AccountMeta::new_readonly(lp.delegate, false),
        ];
        accounts.extend(suffix);
        let kp = t.kp.insecure_clone();
        self.send(
            ProgInstruction::TradeCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                market_id,
                account_b_matcher_sequence: b_seq,
                asset_index: 0,
                size_q,
                fee_bps: 0,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            accounts,
            &[&kp],
        )
    }

    /// A gated open: the client appends the gate and the taker's entry.
    fn open(&mut self, t: &Trader, lp: &Lp, size_q: i128) -> Result<u64, String> {
        let s = self.suffix(&[t.kp.pubkey()], false);
        self.trade_cpi_with(t, lp, size_q, s)
    }

    /// No gate accounts at all.
    fn trade_bare(&mut self, t: &Trader, lp: &Lp, size_q: i128) -> Result<u64, String> {
        self.trade_cpi_with(t, lp, size_q, vec![])
    }

    fn trade_nocpi(
        &mut self,
        a: &Trader,
        b: &Trader,
        size_q: i128,
        suffix: Vec<AccountMeta>,
    ) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(a.portfolio);
        let (b_id, _, b_epoch) = self.identity(b.portfolio);
        let market_id = self.market_id();
        let market = self.market;
        let mut accounts = vec![
            AccountMeta::new(a.kp.pubkey(), true),
            AccountMeta::new(b.kp.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(a.portfolio, false),
            AccountMeta::new(b.portfolio, false),
        ];
        accounts.extend(suffix);
        let (ka, kb) = (a.kp.insecure_clone(), b.kp.insecure_clone());
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                asset_index: 0,
                market_id,
                size_q,
                exec_price: PRICE,
                fee_bps: 0,
                backing_fee_cap_bps: 10_000,
            },
            accounts,
            &[&ka, &kb],
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Tag 127 / 128 authority.
// ─────────────────────────────────────────────────────────────────────────────────────────
#[test]
fn beta_gate_init_is_upgrade_authority_only_and_once() {
    let mut env = Env::bare();
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
    let r = env.init_gate_as(&stranger, DEFAULT_LIMITS);
    assert_err(&r, E_UNAUTHORIZED, "gate init by a non-upgrade-authority");
    assert!(env.svm.get_account(&gate_pda()).is_none() || env.svm.get_account(&gate_pda()).unwrap().data.is_empty());
    env.init_gate(DEFAULT_LIMITS).expect("upgrade authority inits the gate");
    let g = env.gate();
    assert_eq!(g.admin, env.admin.pubkey().to_bytes());
    assert_eq!(g.allowlist_authority, env.allowlister.pubkey().to_bytes());
    assert_eq!(g.guardian, env.guardian.pubkey().to_bytes());
    assert_eq!(g.global_deposit_cap_atoms, DEFAULT_LIMITS.global_cap);
    assert_eq!(g.default_wallet_cap_atoms, DEFAULT_LIMITS.wallet_cap);
    assert_eq!(g.global_deposited_atoms, 0);
    assert!(env.init_gate(DEFAULT_LIMITS).is_err(), "no second init");
    // A gate with a zero role is refused.
    let mut env2 = Env::bare();
    let ua = env2.upgrade_authority.insecure_clone();
    let pd = env2.program_data;
    let r = env2.send(
        ProgInstruction::BetaGate {
            op: bg::OP_INIT,
            admin: [0; 32],
            allowlist_authority: [1; 32],
            guardian: [2; 32],
            flags: 0,
            global_deposit_cap_atoms: 1,
            default_wallet_cap_atoms: 1,
            max_open_oracle_age_slots: 0,
        },
        vec![
            AccountMeta::new(ua.pubkey(), true),
            AccountMeta::new_readonly(pd, false),
            AccountMeta::new(gate_pda(), false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
        ],
        &[&ua],
    );
    assert_err(&r, E_GATE_INVALID, "zero admin");
}

#[test]
fn beta_gate_roles_admin_guardian_allowlister() {
    let mut env = Env::bare();
    env.init_gate(DEFAULT_LIMITS).unwrap();
    let (admin, guardian, allowlister) = (
        env.admin.insecure_clone(),
        env.guardian.insecure_clone(),
        env.allowlister.insecure_clone(),
    );
    // Limits: admin only.
    let mut l = DEFAULT_LIMITS;
    l.global_cap = 5;
    assert_err(&env.set_limits_as(&guardian, l), E_UNAUTHORIZED, "guardian sets limits");
    assert_err(&env.set_limits_as(&allowlister, l), E_UNAUTHORIZED, "allowlister sets limits");
    env.set_limits_as(&admin, l).expect("admin sets limits");
    assert_eq!(env.gate().global_deposit_cap_atoms, 5);
    // Unknown flag bits refused.
    l.flags = 0x80;
    assert_err(&env.set_limits_as(&admin, l), E_GATE_INVALID, "unknown flag");
    // Guardian: reduce-only ON only.
    env.reduce_only_on_as(&guardian).expect("guardian turns reduce-only on");
    assert!(env.gate().reduce_only());
    let mut off = env.current_limits();
    off.flags = 0;
    assert_err(&env.set_limits_as(&guardian, off), E_UNAUTHORIZED, "guardian cannot turn it off");
    assert!(env.gate().reduce_only());
    env.set_limits_as(&admin, off).expect("admin turns it off");
    assert!(!env.gate().reduce_only());
    env.reduce_only_on_as(&admin).expect("admin may also turn it on");
    assert!(env.gate().reduce_only());
    let stranger = Keypair::new();
    assert_err(&env.reduce_only_on_as(&stranger), E_UNAUTHORIZED, "stranger reduce-only");
    // Allowlist: allowlister only.
    let w = Pubkey::new_unique();
    assert_err(&env.allow_as(&admin, &w, 1, 0), E_UNAUTHORIZED, "admin is not the allowlister");
    env.allow_as(&allowlister, &w, 1, 77).expect("allowlister adds");
    let e = env.entry(&w).unwrap();
    assert!(e.allowed);
    assert_eq!(e.cap_atoms, 77);
    env.allow_as(&allowlister, &w, 0, 77).expect("allowlister removes");
    assert!(!env.entry(&w).unwrap().allowed);
    assert_err(&env.allow_as(&allowlister, &w, 2, 0), E_GATE_INVALID, "allowed must be 0/1");
    // Roles: admin rotates; the old allowlister loses the role.
    let new_allow = Keypair::new();
    env.svm.airdrop(&new_allow.pubkey(), 1_000_000_000).unwrap();
    assert_err(
        &env.set_roles_as(&guardian, admin.pubkey(), new_allow.pubkey(), guardian.pubkey()),
        E_UNAUTHORIZED,
        "guardian rotates roles",
    );
    env.set_roles_as(&admin, admin.pubkey(), new_allow.pubkey(), guardian.pubkey())
        .expect("admin rotates");
    assert_err(&env.allow_as(&allowlister, &w, 1, 0), E_UNAUTHORIZED, "old allowlister");
    env.allow_as(&new_allow, &w, 1, 0).expect("new allowlister");
    assert_err(
        &env.set_roles_as(&admin, Pubkey::default(), new_allow.pubkey(), guardian.pubkey()),
        E_GATE_INVALID,
        "zero admin refused",
    );
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// InitMarket gate.
// ─────────────────────────────────────────────────────────────────────────────────────────
#[test]
fn beta_init_market_is_gate_admin_only() {
    let mut env = Env::bare();
    // No gate at all: fail closed.
    assert_err(&env.init_market(false), E_ADMIN_ONLY, "InitMarket before the gate exists");
    env.init_gate(DEFAULT_LIMITS).unwrap();
    assert_err(&env.init_market(false), E_ADMIN_ONLY, "InitMarket without the gate account");
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
    assert_err(
        &env.init_market_as(&stranger, true),
        E_ADMIN_ONLY,
        "InitMarket by a non-admin carrying the gate",
    );
    env.init_market(true).expect("the gate admin creates the market");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Deposits: allowlist, wallet cap, global cap, net of withdrawals.
// ─────────────────────────────────────────────────────────────────────────────────────────
#[test]
fn beta_deposit_allowlist_wallet_cap_global_cap_and_withdraw_release() {
    let mut env = Env::gated();
    let u = Keypair::new();
    env.svm.airdrop(&u.pubkey(), 1_000_000_000).unwrap();
    let p = env.new_portfolio(&u);
    // Not allowlisted.
    assert_err(&env.deposit(&u, p, 1), E_NOT_ALLOWLISTED, "no entry");
    let r = env.deposit_with(&u, p, 1, vec![]);
    assert_err(&r, E_GATE_INVALID, "no gate account at all");
    env.allow(&u.pubkey(), 0, 0);
    assert_err(&env.deposit(&u, p, 1), E_NOT_ALLOWLISTED, "allowed = 0");
    // Another wallet's entry does not count.
    let other = Keypair::new();
    env.allow(&other.pubkey(), 1, 0);
    let s = env.suffix(&[other.pubkey()], true);
    assert_err(&env.deposit_with(&u, p, 1, s), E_NOT_ALLOWLISTED, "someone else's entry");
    // Allowed with a 1,000-atom cap.
    env.allow(&u.pubkey(), 1, 1_000);
    env.deposit(&u, p, 600).expect("under cap");
    env.deposit(&u, p, 400).expect("exactly at cap");
    assert_err(&env.deposit(&u, p, 1), E_WALLET_CAP, "one atom over the wallet cap");
    assert_eq!(env.entry(&u.pubkey()).unwrap().deposited_atoms, 1_000);
    let t = Trader {
        kp: u.insecure_clone(),
        portfolio: p,
    };
    // A withdraw WITHOUT the gate accounts succeeds and releases nothing.
    env.withdraw(&t, 100, false).expect("withdraw without gate accounts");
    assert_eq!(env.entry(&u.pubkey()).unwrap().deposited_atoms, 1_000);
    assert_err(&env.deposit(&u, p, 1), E_WALLET_CAP, "still full");
    // With them it releases exactly what it paid.
    let g0 = env.gate().global_deposited_atoms;
    env.withdraw(&t, 300, true).expect("withdraw with gate accounts");
    assert_eq!(env.entry(&u.pubkey()).unwrap().deposited_atoms, 700);
    assert_eq!(env.gate().global_deposited_atoms, g0 - 300);
    env.deposit(&u, p, 300).expect("room again");
    // Global cap: set it to exactly what is deposited now.
    let mut l = env.current_limits();
    l.global_cap = env.gate().global_deposited_atoms;
    env.set_limits(l);
    env.allow(&u.pubkey(), 1, 10 * DEPOSIT);
    assert_err(&env.deposit(&u, p, 1), E_GLOBAL_CAP, "one atom over the global cap");
    l.global_cap += 5;
    env.set_limits(l);
    env.deposit(&u, p, 5).expect("exactly at the global cap");
    assert_err(&env.deposit(&u, p, 1), E_GLOBAL_CAP, "full again");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Opens: allowlist, reduce-only, gate account, OI cap, staleness (tighten-only).
// ─────────────────────────────────────────────────────────────────────────────────────────
#[test]
fn beta_open_admission() {
    let mut env = Env::gated();
    let lp = env.lp();
    let a = env.trader();
    env.push_auth_mark();
    env.open(&a, &lp, 5 * Q).expect("allowlisted open");
    assert_eq!(env.pos(a.portfolio), 5 * Q);
    // No gate accounts: an open is refused, a reduce is not.
    assert_err(&env.trade_bare(&a, &lp, Q), E_GATE_INVALID, "open without the gate");
    env.trade_bare(&a, &lp, -Q).expect("reduce without the gate");
    // Delisted: opens refused, reductions fine.
    env.allow(&a.kp.pubkey(), 0, 0);
    assert_err(&env.open(&a, &lp, Q), E_NOT_ALLOWLISTED, "delisted open");
    env.open(&a, &lp, -Q).expect("delisted reduce");
    env.allow(&a.kp.pubkey(), 1, 0);
    // A flip is an open.
    assert_err(&env.trade_bare(&a, &lp, -10 * Q), E_GATE_INVALID, "flip without the gate");
    // Reduce-only switch.
    let g = env.guardian.insecure_clone();
    env.reduce_only_on_as(&g).unwrap();
    assert_err(&env.open(&a, &lp, Q), E_REDUCE_ONLY, "open under reduce-only");
    assert_err(&env.open(&a, &lp, -10 * Q), E_REDUCE_ONLY, "flip under reduce-only");
    env.open(&a, &lp, -Q).expect("reduce under reduce-only");
    let mut l = env.current_limits();
    l.flags = 0;
    env.set_limits(l);
    env.open(&a, &lp, Q).expect("reopened");
    // Unset side OI cap: opens refused on a gated deployment.
    env.set_risk_limits(0, 1);
    assert_err(&env.open(&a, &lp, Q), E_GATE_INVALID, "open with no side OI cap");
    env.open(&a, &lp, -Q).expect("reduce with no side OI cap");
    env.set_risk_limits(1_000 * POS_SCALE, 1);
    // Staleness: the gate tightens the 150-slot bound to 20.
    l.max_age = 20;
    env.set_limits(l);
    let s = env.last_good_oracle_slot() + 21;
    env.warp(s);
    assert_err(&env.open(&a, &lp, Q), E_STALE_OPEN, "21 slots > gate bound 20");
    env.open(&a, &lp, -Q).expect("stale reduce");
    // ...but can never loosen it. (ext mode 0 so the matcher's own 150-slot mark-age check is
    // not what refuses: the wrapper's bound is under test.)
    l.max_age = 10_000;
    env.set_limits(l);
    env.set_risk_limits(1_000 * POS_SCALE, 0);
    let s = env.last_good_oracle_slot() + 151;
    env.warp(s);
    assert_err(&env.open(&a, &lp, Q), E_STALE_OPEN, "151 slots > build bound 150");
    env.set_risk_limits(1_000 * POS_SCALE, 1);
    env.push_auth_mark();
    env.open(&a, &lp, Q).expect("fresh again");
    // TradeNoCpi: both signers need entries for their own opens.
    let b = env.trader();
    let c = env.trader();
    let s = env.suffix(&[b.kp.pubkey()], false);
    assert_err(&env.trade_nocpi(&b, &c, Q, s), E_NOT_ALLOWLISTED, "c's entry missing");
    let s = env.suffix(&[b.kp.pubkey(), c.kp.pubkey()], false);
    env.trade_nocpi(&b, &c, Q, s).expect("both entries");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// THE EXIT MATRIX: every exit, every gate state, no gate account.
// ─────────────────────────────────────────────────────────────────────────────────────────
#[derive(Clone, Copy, Debug)]
enum GateState {
    Normal,
    ReduceOnly,
    Delisted,
    WalletCapFull,
    GlobalCapFull,
    OracleStale,
    OiCapFull,
    All,
}

const ALL_STATES: [GateState; 8] = [
    GateState::Normal,
    GateState::ReduceOnly,
    GateState::Delisted,
    GateState::WalletCapFull,
    GateState::GlobalCapFull,
    GateState::OracleStale,
    GateState::OiCapFull,
    GateState::All,
];

/// Market with an LP and two allowlisted traders holding positions (A long 5, B short 3), the
/// permissionless stale resolve configured (9,000 slots, force-close delay 5), then `s` applied.
fn world(s: GateState) -> (Env, Lp, Trader, Trader) {
    let mut env = Env::gated();
    env.configure_stale_resolve(9_000, 5);
    let lp = env.lp();
    let a = env.trader();
    let b = env.trader();
    env.push_auth_mark();
    env.open(&a, &lp, 5 * Q).expect("A long 5");
    env.open(&b, &lp, -3 * Q).expect("B short 3");
    let apply = |env: &mut Env, s: GateState| match s {
        GateState::Normal | GateState::All => {}
        GateState::ReduceOnly => {
            let g = env.guardian.insecure_clone();
            env.reduce_only_on_as(&g).unwrap();
        }
        GateState::Delisted => {
            env.allow(&a.kp.pubkey(), 0, 0);
            env.allow(&b.kp.pubkey(), 0, 0);
        }
        GateState::WalletCapFull => {
            env.allow(&a.kp.pubkey(), 1, DEPOSIT);
            env.allow(&b.kp.pubkey(), 1, DEPOSIT);
            assert_err(&env.deposit(&a.kp, a.portfolio, 1), E_WALLET_CAP, "A's cap is full");
        }
        GateState::GlobalCapFull => {
            let mut l = env.current_limits();
            l.global_cap = env.gate().global_deposited_atoms;
            env.set_limits(l);
            assert_err(&env.deposit(&a.kp, a.portfolio, 1), E_GLOBAL_CAP, "global cap is full");
        }
        GateState::OracleStale => {
            let s = env.last_good_oracle_slot() + 1_000;
            env.warp(s);
        }
        GateState::OiCapFull => {
            // Long OI is exactly A's 5: no long may be added.
            env.set_risk_limits(5 * POS_SCALE, 1);
        }
    };
    if let GateState::All = s {
        for x in [
            // Order matters only for the setup assertions: the allowlist is checked before the
            // wallet cap, the wallet cap before the global cap; WalletCapFull re-allows the wallet
            // with a cap, so Delisted comes after it.
            GateState::GlobalCapFull,
            GateState::WalletCapFull,
            GateState::Delisted,
            GateState::ReduceOnly,
            GateState::OiCapFull,
            GateState::OracleStale,
        ] {
            apply(&mut env, x);
        }
    } else {
        apply(&mut env, s);
    }
    // The state really refuses opens (except Normal; WalletCap/GlobalCap gate deposits only).
    let r = env.open(&a, &lp, Q);
    match s {
        GateState::Normal | GateState::WalletCapFull | GateState::GlobalCapFull => {
            r.unwrap_or_else(|e| panic!("{s:?}: opens still work: {e}"));
            env.trade_bare(&a, &lp, -Q).unwrap();
        }
        _ => assert!(r.is_err(), "{s:?}: an open must be refused in this state"),
    }
    (env, lp, a, b)
}

#[test]
fn beta_exits_succeed_in_every_gate_state() {
    for s in ALL_STATES {
        // 1. reduce, 2. close, 3. withdraw (TradeCpi / Withdraw with NO gate accounts).
        let (mut env, lp, a, b) = world(s);
        env.trade_bare(&a, &lp, -2 * Q)
            .unwrap_or_else(|e| panic!("{s:?}: reduce: {e}"));
        assert_eq!(env.pos(a.portfolio), 3 * Q, "{s:?}");
        env.trade_bare(&a, &lp, -3 * Q)
            .unwrap_or_else(|e| panic!("{s:?}: close: {e}"));
        assert_eq!(env.pos(a.portfolio), 0, "{s:?}");
        env.trade_bare(&b, &lp, Q)
            .unwrap_or_else(|e| panic!("{s:?}: short reduce: {e}"));
        assert_eq!(env.pos(b.portfolio), -2 * Q, "{s:?}");
        env.withdraw(&a, DEPOSIT / 2, false)
            .unwrap_or_else(|e| panic!("{s:?}: withdraw (flat): {e}"));
        // Withdraw is flat-only in v2.2 (engine Custom 19 with any active leg): B closes first.
        env.trade_bare(&b, &lp, 2 * Q)
            .unwrap_or_else(|e| panic!("{s:?}: short close: {e}"));
        env.withdraw(&b, 1_000, false)
            .unwrap_or_else(|e| panic!("{s:?}: withdraw after close: {e}"));
        env.withdraw(&a, 1_000, true)
            .unwrap_or_else(|e| panic!("{s:?}: withdraw with gate accounts: {e}"));

        // 4. resolve claim: admin resolves, each owner claims (A flat, B with a position).
        let (mut env, _lp, a, b) = world(s);
        env.resolve_market()
            .unwrap_or_else(|e| panic!("{s:?}: ResolveMarket: {e}"));
        let paid_b = env
            .close_resolved(&b, true)
            .unwrap_or_else(|e| panic!("{s:?}: owner claim (open position): {e}"));
        assert!(paid_b > 0, "{s:?}: B paid");
        let paid_a = env
            .close_resolved(&a, true)
            .unwrap_or_else(|e| panic!("{s:?}: owner claim: {e}"));
        assert!(paid_a > 0, "{s:?}: A paid");

        // 5. force close: after the force-close delay a STRANGER closes A's open position and
        //    the payout goes to A.
        let (mut env, _lp, a, _b) = world(s);
        env.resolve_market().unwrap();
        let s2 = env.slot() + 6;
        env.warp(s2);
        let paid = env
            .close_resolved(&a, false)
            .unwrap_or_else(|e| panic!("{s:?}: force close by a stranger: {e}"));
        assert!(paid > 0, "{s:?}: force-closed owner paid");
        assert_eq!(env.pos(a.portfolio), 0, "{s:?}: force-closed");

        // 6. dead keeper, no admin: permissionless stale resolve, then claims.
        let (mut env, _lp, a, b) = world(s);
        let s3 = env.last_good_oracle_slot() + 9_001;
        env.warp(s3);
        env.resolve_stale()
            .unwrap_or_else(|e| panic!("{s:?}: ResolveStalePermissionless: {e}"));
        env.close_resolved(&a, true)
            .unwrap_or_else(|e| panic!("{s:?}: claim after stale resolve: {e}"));
        let s4 = env.slot() + 6;
        env.warp(s4);
        env.close_resolved(&b, false)
            .unwrap_or_else(|e| panic!("{s:?}: stranger claim after stale resolve: {e}"));
        println!("{s:?}: all exits OK");
    }
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Wire codec (host only) and the plain build.
// ─────────────────────────────────────────────────────────────────────────────────────────
#[test]
fn beta_codec_roundtrip_and_strictness() {
    let full = ProgInstruction::BetaGate {
        op: bg::OP_INIT,
        admin: [1; 32],
        allowlist_authority: [2; 32],
        guardian: [3; 32],
        flags: 1,
        global_deposit_cap_atoms: u128::MAX - 1,
        default_wallet_cap_atoms: 7,
        max_open_oracle_age_slots: 75,
    };
    let bytes = full.encode();
    assert_eq!(bytes.len(), 2 + 137, "op 0 payload is 137 B");
    assert_eq!(ProgInstruction::decode(&bytes).unwrap().encode(), bytes);
    let mut long = bytes.clone();
    long.push(0);
    assert!(ProgInstruction::decode(&long).is_err(), "trailing byte refused");
    assert!(ProgInstruction::decode(&bytes[..bytes.len() - 1]).is_err(), "short refused");
    for (op, len) in [
        (bg::OP_SET_LIMITS, 41usize),
        (bg::OP_SET_ROLES, 96),
        (bg::OP_REDUCE_ONLY_ON, 0),
    ] {
        let ix = ProgInstruction::BetaGate {
            op,
            admin: if op == bg::OP_SET_ROLES { [4; 32] } else { [0; 32] },
            allowlist_authority: if op == bg::OP_SET_ROLES { [5; 32] } else { [0; 32] },
            guardian: if op == bg::OP_SET_ROLES { [6; 32] } else { [0; 32] },
            flags: if op == bg::OP_SET_LIMITS { 1 } else { 0 },
            global_deposit_cap_atoms: if op == bg::OP_SET_LIMITS { 9 } else { 0 },
            default_wallet_cap_atoms: if op == bg::OP_SET_LIMITS { 8 } else { 0 },
            max_open_oracle_age_slots: if op == bg::OP_SET_LIMITS { 3 } else { 0 },
        };
        let b = ix.encode();
        assert_eq!(b.len(), 2 + len, "op {op}");
        assert_eq!(ProgInstruction::decode(&b).unwrap().encode(), b, "op {op}");
    }
    assert!(ProgInstruction::decode(&[127, 4]).is_err(), "unknown op");
    let a = ProgInstruction::BetaAllowlist {
        wallet: [9; 32],
        allowed: 1,
        cap_atoms: 12345,
    };
    let b = a.encode();
    assert_eq!(b.len(), 1 + 49);
    assert_eq!(ProgInstruction::decode(&b).unwrap().encode(), b);
}

#[test]
fn beta_tags_are_refused_on_the_plain_devnet_build() {
    // The plain `--features devnet` build (no beta-gate): tags 127 / 128 answer 145 and nothing
    // is created; InitMarket needs no gate (every other suite relies on that).
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("target/deploy/percolator_prog.so");
    let plain = std::env::var_os("P1_WRAPPER_SO").map(PathBuf::from).unwrap_or(path);
    let mut env = Env::bare();
    env.svm.add_program(env.program_id, &std::fs::read(plain).expect("plain BPF"));
    assert_err(&env.init_gate(DEFAULT_LIMITS), E_GATE_INVALID, "tag 127 on a plain build");
    assert!(env
        .svm
        .get_account(&gate_pda())
        .map(|a| a.data.is_empty())
        .unwrap_or(true));
    let (al, w) = (env.allowlister.insecure_clone(), Pubkey::new_unique());
    assert_err(&env.allow_as(&al, &w, 1, 0), E_GATE_INVALID, "tag 128 on a plain build");
    env.init_market(false).expect("plain build: InitMarket needs no gate");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Hybrid (Pyth) asset: the build leaves it unbound (after-hours trading); the gate bounds it.
// ─────────────────────────────────────────────────────────────────────────────────────────
fn pyth_account(env: &mut Env, feed: &[u8; 32], price: i64, publish_time: i64) -> Pubkey {
    let mut data = vec![0u8; 134];
    data[0..8].copy_from_slice(&[0x22, 0xf1, 0x23, 0x63, 0x9d, 0x7e, 0xf4, 0xcd]);
    data[40] = 1;
    data[41..73].copy_from_slice(feed);
    data[73..81].copy_from_slice(&price.to_le_bytes());
    data[81..89].copy_from_slice(&1u64.to_le_bytes());
    data[89..93].copy_from_slice(&(-6i32).to_le_bytes());
    data[93..101].copy_from_slice(&publish_time.to_le_bytes());
    let key = Pubkey::new_unique();
    env.svm
        .set_account(
            key,
            Account {
                lamports: 1_000_000_000,
                data,
                owner: percolator_prog::oracle_v16::PYTH_RECEIVER_PROGRAM_ID,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    key
}

#[test]
fn beta_gate_bounds_hybrid_opens_which_the_build_leaves_to_after_hours() {
    let mut env = Env::bare();
    env.init_gate(DEFAULT_LIMITS).unwrap();
    env.init_market(true).unwrap();
    let feed = [7u8; 32];
    let mut clock = env.svm.get_sysvar::<Clock>();
    clock.unix_timestamp = 1_000;
    env.svm.set_sysvar::<Clock>(&clock);
    let now_ts = 1_000;
    let leg = pyth_account(&mut env, &feed, 1_000_000, now_ts); // $1.00 at expo -6
    let (now_slot, seq, market_id) = (env.slot(), env.seqs().oracle_observation + 1, env.market_id());
    let (admin, m) = (env.admin.insecure_clone(), env.market);
    env.send(
        ProgInstruction::ConfigureHybridOracle {
            market_id,
            asset_index: 0,
            now_slot,
            now_unix_ts: now_ts,
            oracle_leg_count: 1,
            oracle_leg_flags: 0,
            max_staleness_secs: 60,
            hybrid_soft_stale_slots: 100_000,
            mark_ewma_halflife_slots: 1,
            mark_min_fee: 0,
            invert: 0,
            unit_scale: 0,
            conf_filter_bps: 500,
            oracle_leg_feeds: [feed, [0; 32], [0; 32]],
            observation_sequence: seq,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new_readonly(leg, false),
        ],
        &[&admin],
    )
    .expect("configure single-leg Hybrid (Pyth)");
    env.set_risk_limits(1_000 * POS_SCALE, 0);
    let lp = env.lp();
    let a = env.trader();
    env.open(&a, &lp, 2 * Q).expect("fresh Hybrid open");
    // 1,000 slots with no newer publish read: inside the 100,000-slot soft-stale window.
    let s = env.last_good_oracle_slot() + 1_000;
    env.warp(s);
    // Gate bound unset: the build leaves Hybrid to its own after-hours rules -> fills.
    env.open(&a, &lp, Q).expect("Hybrid open, gate bound unset");
    // Gate bound 500: the same open is refused; a reduce is not.
    let mut l = env.current_limits();
    l.max_age = 500;
    env.set_limits(l);
    assert_err(&env.open(&a, &lp, Q), E_STALE_OPEN, "Hybrid open past the gate bound");
    env.trade_bare(&a, &lp, -Q).expect("Hybrid reduce past the gate bound");
    assert_eq!(env.pos(a.portfolio), 2 * Q);
}
