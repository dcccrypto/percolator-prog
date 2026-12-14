#![cfg(not(kani))]
//! v22dev item 5 (dev-gate): the BETA GATE on the LP side, driven through the REAL wrapper BPF
//! built `cargo build-sbf --features devnet,beta-gate` (copied to
//! `target/deploy/percolator_prog_beta_gate.so` by `scripts/ci-test.sh` before `cargo test`;
//! override with `BETA_GATE_SO`) and the REAL canonical vault-LP matcher (`V22_MATCHER_SO`, else
//! `../percolator-match/target/deploy/percolator_match.so`, loaded at
//! `CANONICAL_VAULT_LP_MATCHER_PROGRAM`) in LiteSVM.
//!
//! The market is created PERMISSIONLESSLY through the gated InitMarket (launch suffix: gate,
//! `["beta_creator", creator]`, system program) under launch rules that allow the harness mint;
//! the vault is then bound (tag 94), given a bond tranche (107) and funded by an Earn depositor
//! (75), the junior (96, the market creator) and a bond holder (108). The harness is adapted from
//! tests/v22_bonds.rs (a test binary cannot import another's helpers).
//!
//! * `beta_lp_deposits_need_the_allowlist_and_fit_the_market_cap`: for tags 75, 96 and 108 --
//!   without the gate suffix 145; with the suffix but the depositor not allowlisted (no entry,
//!   then `allowed = 0`) 141; allowlisted OK; with `market_tvl_cap_atoms` set to the current
//!   vault balance 143; with the cap raised by exactly the deposit OK.
//! * `beta_lp_exits_succeed_in_every_gate_state`: in a fresh world per gate state (normal,
//!   reduce-only ON, depositors delisted, market cap full, all of them at once) and WITHOUT any
//!   gate account: junior withdraw (97), bond request (109) + execute (110) after the tranche
//!   cooldown, Earn request (RequestRedeemLpSharesV22, 76) + execute (77) after the bound-vault
//!   cooldown each pay out (> 0 to the destination token account).
use litesvm::LiteSVM;
use percolator_prog::{
    beta_gate_v22 as bg,
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    state::{
        self, derive_lp_backing_ledger, derive_lp_escrow, derive_lp_redemption,
        derive_lp_vault_mint, derive_lp_vault_registry, derive_vault_lp_state,
    },
};
use solana_sdk::{
    account::Account,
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

const DOMAIN: u16 = 0; // asset 0, long side
const MATCHER_CONTEXT_LEN: usize = 320;
const CANONICAL_MATCHER: Pubkey = percolator_prog::constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM;
const PRICE: u64 = 10_000_000; // $10.00 e6
const BOUND_COOLDOWN: u64 = percolator_prog::constants::MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS;
/// Bond tranche withdraw cooldown (slots), as in tests/v22_bonds.rs.
const COOLDOWN: u32 = 9_000;
const U: u64 = 1_000_000;
/// A market TVL cap that never binds.
const BIG_CAP: u128 = 1_000_000_000 * U as u128;

const E_NOT_ALLOWLISTED: &str = "Custom(141)";
const E_MARKET_CAP: &str = "Custom(143)";
const E_GATE_INVALID: &str = "Custom(145)";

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
            let mut h = PathBuf::from(std::env::var_os("HOME").expect("HOME"));
            h.push(".cargo");
            h
        });
    for reg in std::fs::read_dir(cargo_home.join("registry/src")).expect("registry/src") {
        let cand = reg
            .expect("entry")
            .path()
            .join("litesvm-0.1.0/src/spl/programs/spl_token-3.5.0.so");
        if cand.exists() {
            return cand;
        }
    }
    panic!("spl_token BPF not found");
}

fn make_mint_data() -> Vec<u8> {
    let mut d = vec![0u8; Mint::LEN];
    Mint::pack(
        Mint {
            mint_authority: COption::None,
            supply: 0,
            decimals: 0,
            is_initialized: true,
            freeze_authority: COption::None,
        },
        &mut d,
    )
    .unwrap();
    d
}

fn make_token_data(mint: Pubkey, owner: Pubkey, amount: u64) -> Vec<u8> {
    let mut d = vec![0u8; TokenAccount::LEN];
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
        &mut d,
    )
    .unwrap();
    d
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

fn gate_pda() -> Pubkey {
    Pubkey::find_program_address(&[bg::GATE_SEED], &percolator_prog::id()).0
}

fn entry_pda(wallet: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[bg::ENTRY_SEED, wallet.as_ref()], &percolator_prog::id()).0
}

fn creator_pda(creator: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[bg::CREATOR_SEED, creator.as_ref()], &percolator_prog::id()).0
}

/// Every program instruction is sent after the two compute-budget instructions, so a single
/// program instruction is transaction instruction 2.
fn assert_err<T: std::fmt::Debug>(r: &Result<T, String>, code: &str, what: &str) {
    match r {
        Err(e) => assert!(
            e.contains(&format!("InstructionError(2, {code})")),
            "{what}: expected {code}, got {e}"
        ),
        Ok(v) => panic!("{what}: expected {code}, got Ok({v:?})"),
    }
}

/// Whether an LP-side deposit carries the gate suffix `[gate, entry(depositor)]`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gate {
    Without,
    With,
}

struct Lp {
    portfolio: Pubkey,
}

struct Depositor {
    kp: Keypair,
    source: Pubkey,
    lp_ata: Pubkey,
    dest: Pubkey,
    redemption: Pubkey,
}

struct BondHolder {
    kp: Keypair,
    source: Pubkey,
    position: Pubkey,
}

struct Env {
    svm: LiteSVM,
    pid: Pubkey,
    payer: Keypair,
    /// Upgrade authority (ProgramData mock), gate admin, market creator / authority (so also
    /// the junior and the AUTH_MARK pusher = the gate's `mark_pusher`).
    admin: Keypair,
    allowlister: Keypair,
    guardian: Keypair,
    market: Pubkey,
    mint: Pubkey,
    vault_token: Pubkey,
    vault_authority: Pubkey,
    registry: Pubkey,
    lp_mint: Pubkey,
    escrow: Pubkey,
    ledger: Pubkey,
    sibling: Pubkey,
    vault_lp: Pubkey,
    matcher: Pubkey,
    plen: usize,
    slot: u64,
}

impl Env {
    /// Gated wrapper + canonical matcher + SPL token; gate initialised (market cap `BIG_CAP`),
    /// launch rules allowing this env's mint (0 decimals, pusher = admin); the market created by
    /// `admin` through the gated InitMarket (IM = MM = 1,000 bps, 500 bps/slot); AUTH_MARK
    /// configured; LP vault created (74, bound-vault cooldown).
    fn new() -> Env {
        let mut svm = LiteSVM::new();
        let pid = percolator_prog::id();
        svm.add_program(pid, &std::fs::read(gated_so()).expect("read gated BPF"));
        svm.add_program(spl_token::ID, &std::fs::read(spl_token_program_path()).unwrap());
        let matcher = CANONICAL_MATCHER;
        svm.add_program(matcher, &std::fs::read(matcher_path()).unwrap());
        let payer = Keypair::new();
        let admin = Keypair::new();
        let allowlister = Keypair::new();
        let guardian = Keypair::new();
        for k in [&payer, &admin, &allowlister, &guardian] {
            svm.airdrop(&k.pubkey(), 1_000_000_000_000).unwrap();
        }
        let market_kp = Keypair::new();
        let market = market_kp.pubkey();
        let mint = Pubkey::new_unique();
        let acct = |data: Vec<u8>, owner: Pubkey| Account {
            lamports: 1_000_000_000,
            data,
            owner,
            executable: false,
            rent_epoch: 0,
        };
        svm.set_account(mint, acct(make_mint_data(), spl_token::ID)).unwrap();
        svm.set_account(
            market,
            acct(vec![0u8; state::market_account_len_for_capacity(1).unwrap()], pid),
        )
        .unwrap();
        let vault_authority = Pubkey::find_program_address(&[b"vault", market.as_ref()], &pid).0;
        let vault_token = canonical_vault_ata(&vault_authority, &mint);
        svm.set_account(
            vault_token,
            acct(make_token_data(mint, vault_authority, 0), spl_token::ID),
        )
        .unwrap();
        let mut env = Env {
            svm,
            pid,
            payer,
            admin,
            allowlister,
            guardian,
            market,
            mint,
            vault_token,
            vault_authority,
            registry: derive_lp_vault_registry(&pid, &market).0,
            lp_mint: derive_lp_vault_mint(&pid, &market).0,
            escrow: derive_lp_escrow(&pid, &market).0,
            ledger: derive_lp_backing_ledger(&pid, &market, DOMAIN).0,
            sibling: derive_lp_backing_ledger(&pid, &market, DOMAIN ^ 1).0,
            vault_lp: derive_vault_lp_state(&pid, &market).0,
            matcher,
            plen: state::portfolio_account_len_for_market_slots(1).unwrap(),
            slot: 1,
        };
        env.svm.warp_to_slot(1);
        let admin = env.admin.insecure_clone();
        let a = admin.pubkey();
        env.set_program_data_authority(&a);

        // ── the gate: init (upgrade authority), launch rules (admin) ──
        let (allow, guard) = (env.allowlister.pubkey(), env.guardian.pubkey());
        let pd = env.program_data_key();
        env.send(
            ProgInstruction::BetaGate {
                op: bg::OP_INIT,
                admin: a.to_bytes(),
                allowlist_authority: allow.to_bytes(),
                guardian: guard.to_bytes(),
                flags: 0,
                market_tvl_cap_atoms: BIG_CAP,
                default_wallet_cap_atoms: BIG_CAP,
                max_open_oracle_age_slots: 0,
            },
            vec![
                AccountMeta::new(a, true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(gate_pda(), false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&admin],
        )
        .expect("init gate");
        let mut mints = [[0u8; 32]; bg::MAX_COLLATERAL_MINTS];
        mints[0] = mint.to_bytes();
        env.send(
            ProgInstruction::BetaGateSetLaunch {
                rules: Box::new(bg::LaunchRules {
                    collateral_decimals: 0,
                    mark_pusher: a.to_bytes(),
                    collateral_mint_count: 1,
                    collateral_mints: mints,
                    ..bg::LaunchRules::default()
                }),
            },
            vec![
                AccountMeta::new_readonly(a, true),
                AccountMeta::new(gate_pda(), false),
            ],
            &[&admin],
        )
        .expect("set launch rules");

        // ── the market, through the gated InitMarket (launch suffix) ──
        let init = ProgInstruction::InitMarket {
            max_portfolio_assets: 1,
            h_min: 0,
            h_max: 10,
            initial_price: PRICE,
            min_nonzero_mm_req: 1,
            min_nonzero_im_req: 2,
            maintenance_margin_bps: 1_000,
            initial_margin_bps: 1_000,
            max_trading_fee_bps: bg::BUILD_MAX_TRADING_FEE_BPS, // round 4: the gate fee ceiling
            trade_fee_base_bps: 0,
            liquidation_fee_bps: 0,
            liquidation_fee_cap: 0,
            min_liquidation_abs: 0,
            max_price_move_bps_per_slot: 500,
            max_accrual_dt_slots: 1,
            max_abs_funding_e9_per_slot: 0,
            min_funding_lifetime_slots: 1,
            max_account_b_settlement_chunks: 1,
            max_bankrupt_close_chunks: 1,
            max_bankrupt_close_lifetime_slots: 100,
            maintenance_fee_per_slot: 0,
        };
        env.send(
            init,
            vec![
                AccountMeta::new(a, true),
                AccountMeta::new(market, true),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new(gate_pda(), false),
                AccountMeta::new(creator_pda(&a), false),
                // Round 3: the market's `["beta_market", market]` record (receives the bond).
                AccountMeta::new(
                    Pubkey::find_program_address(
                        &[bg::MARKET_SEED, market.as_ref()],
                        &percolator_prog::id(),
                    )
                    .0,
                    false,
                ),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&admin, &market_kp],
        )
        .expect("gated init market");
        let (seq, market_id) = (env.oracle_seq() + 1, env.market_id());
        env.send(
            ProgInstruction::ConfigureAuthMark {
                market_id,
                asset_index: 0,
                now_slot: 1,
                initial_mark_e6: PRICE,
                observation_sequence: seq,
            },
            vec![AccountMeta::new(a, true), AccountMeta::new(market, false)],
            &[&admin],
        )
        .expect("configure auth mark");
        let (registry, lp_mint) = (env.registry, env.lp_mint);
        env.send(
            ProgInstruction::CreateLpVault {
                fee_share_bps: 5_000,
                redemption_cooldown_slots: BOUND_COOLDOWN,
                oi_reservation_threshold_bps: 0,
                domain: DOMAIN,
            },
            vec![
                AccountMeta::new(a, true),
                AccountMeta::new(market, false),
                AccountMeta::new(registry, false),
                AccountMeta::new(lp_mint, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(mint, false),
            ],
            &[&admin],
        )
        .expect("create lp vault");
        env
    }

    fn send(
        &mut self,
        ix: ProgInstruction,
        accounts: Vec<AccountMeta>,
        extra: &[&Keypair],
    ) -> Result<(), String> {
        let instructions = vec![
            ComputeBudgetInstruction::request_heap_frame(128 * 1024),
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            Instruction {
                program_id: self.pid,
                accounts,
                data: ix.encode(),
            },
        ];
        let mut signers = vec![&self.payer];
        signers.extend_from_slice(extra);
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &instructions,
            Some(&self.payer.pubkey()),
            &signers,
            self.svm.latest_blockhash(),
        );
        self.svm
            .send_transaction(tx)
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }

    fn program_data_key(&self) -> Pubkey {
        Pubkey::find_program_address(&[self.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID).0
    }

    /// STATE POKE: the ProgramData account (no instruction creates it in LiteSVM).
    fn set_program_data_authority(&mut self, authority: &Pubkey) {
        let mut pd = vec![0u8; 45];
        pd[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd[12] = 1;
        pd[13..45].copy_from_slice(authority.as_ref());
        let key = self.program_data_key();
        self.svm
            .set_account(
                key,
                Account {
                    lamports: 1_000_000_000,
                    data: pd,
                    owner: solana_sdk::bpf_loader_upgradeable::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
    }

    fn oracle_seq(&self) -> u64 {
        let data = self.svm.get_account(&self.market).unwrap().data;
        state::read_asset_control_sequences(&data, 0)
            .unwrap()
            .oracle_observation
    }

    fn market_id(&self) -> u64 {
        state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
            .3
    }

    fn tok(&self, key: Pubkey) -> u64 {
        TokenAccount::unpack(&self.svm.get_account(&key).unwrap().data)
            .unwrap()
            .amount
    }

    fn vault_balance(&self) -> u128 {
        self.tok(self.vault_token) as u128
    }

    fn token_account(&mut self, mint: Pubkey, owner: Pubkey, amount: u64) -> Pubkey {
        let key = Pubkey::new_unique();
        self.svm
            .set_account(
                key,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(mint, owner, amount),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        key
    }

    fn ext_key(&self) -> Pubkey {
        state::derive_vault_lp_ext(&self.pid, &self.market).0
    }

    fn lev_guard_key(&self) -> Pubkey {
        state::derive_lev_guard(&self.pid, &self.market).0
    }

    fn tranche_key(&self) -> Pubkey {
        state::derive_bond_tranche(&self.pid, &self.market).0
    }

    // ── gate ────────────────────────────────────────────────────────────────────────────────

    fn gate(&self) -> bg::BetaGate {
        let d = self.svm.get_account(&gate_pda()).expect("gate").data;
        bg::BetaGate::decode_body(&d[bg::HEADER_LEN..]).expect("valid gate")
    }

    /// Tag 127 op 1 (admin): keep every limit, set the flags and the market TVL cap.
    fn set_flags_and_cap(&mut self, flags: u8, market_cap: u128) {
        let g = self.gate();
        let admin = self.admin.insecure_clone();
        self.send(
            ProgInstruction::BetaGate {
                op: bg::OP_SET_LIMITS,
                admin: [0; 32],
                allowlist_authority: [0; 32],
                guardian: [0; 32],
                flags,
                market_tvl_cap_atoms: market_cap,
                default_wallet_cap_atoms: g.default_wallet_cap_atoms,
                max_open_oracle_age_slots: g.max_open_oracle_age_slots,
            },
            vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new(gate_pda(), false),
            ],
            &[&admin],
        )
        .expect("admin sets limits");
        assert_eq!(self.gate().market_tvl_cap_atoms, market_cap);
    }

    fn set_market_cap(&mut self, market_cap: u128) {
        let flags = self.gate().flags;
        self.set_flags_and_cap(flags, market_cap);
    }

    /// Tag 127 op 3, signed by the guardian.
    fn reduce_only_on(&mut self) {
        let guardian = self.guardian.insecure_clone();
        self.send(
            ProgInstruction::BetaGate {
                op: bg::OP_REDUCE_ONLY_ON,
                admin: [0; 32],
                allowlist_authority: [0; 32],
                guardian: [0; 32],
                flags: 0,
                market_tvl_cap_atoms: 0,
                default_wallet_cap_atoms: 0,
                max_open_oracle_age_slots: 0,
            },
            vec![
                AccountMeta::new_readonly(guardian.pubkey(), true),
                AccountMeta::new(gate_pda(), false),
            ],
            &[&guardian],
        )
        .expect("guardian turns reduce-only on");
        assert_eq!(self.gate().flags & bg::FLAG_REDUCE_ONLY, bg::FLAG_REDUCE_ONLY);
    }

    /// Tag 128 (allowlist authority).
    fn allow(&mut self, wallet: &Pubkey, allowed: u8) {
        let a = self.allowlister.insecure_clone();
        self.send(
            ProgInstruction::BetaAllowlist {
                wallet: wallet.to_bytes(),
                allowed,
                cap_atoms: 0,
            },
            vec![
                AccountMeta::new(a.pubkey(), true),
                AccountMeta::new_readonly(gate_pda(), false),
                AccountMeta::new(entry_pda(wallet), false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&a],
        )
        .expect("allowlist");
    }

    /// The LP-side deposit suffix, appended at the very END of the account list.
    fn with_gate(accts: &mut Vec<AccountMeta>, depositor: &Pubkey, gate: Gate) {
        if gate == Gate::With {
            accts.push(AccountMeta::new_readonly(gate_pda(), false));
            accts.push(AccountMeta::new_readonly(entry_pda(depositor), false));
        }
    }

    // ── vault LP: bind (94), bond tranche (107) ─────────────────────────────────────────────

    /// Tag 94 with the auto-pin tail: binds the vault LP to the canonical matcher.
    fn bind(&mut self, floor_bps: u16) -> Lp {
        let admin = self.admin.insecure_clone();
        let lp_kp = Keypair::new();
        let lp = lp_kp.pubkey();
        let ctx = Pubkey::new_unique();
        let acct = |len: usize, owner: Pubkey| Account {
            lamports: 1_000_000_000,
            data: vec![0u8; len],
            owner,
            executable: false,
            rent_epoch: 0,
        };
        self.svm.set_account(lp, acct(self.plen, self.pid)).unwrap();
        self.svm
            .set_account(ctx, acct(MATCHER_CONTEXT_LEN, self.matcher))
            .unwrap();
        let delegate = Pubkey::find_program_address(
            &[
                b"matcher",
                self.market.as_ref(),
                lp.as_ref(),
                self.registry.as_ref(),
                self.matcher.as_ref(),
                ctx.as_ref(),
            ],
            &self.pid,
        )
        .0;
        let accts = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.vault_lp, false),
            AccountMeta::new(lp, true),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new_readonly(self.ledger, false),
            AccountMeta::new_readonly(self.sibling, false),
            AccountMeta::new_readonly(self.matcher, false),
            AccountMeta::new(ctx, false),
            AccountMeta::new_readonly(delegate, false),
        ];
        self.send(
            ProgInstruction::InitVaultLp {
                junior_floor_bps: floor_bps,
            },
            accts,
            &[&admin, &lp_kp],
        )
        .expect("tag 94 bind + auto-pin");
        Lp { portfolio: lp }
    }

    /// Tag 107 (market authority): coupon 0, no bonus, `COOLDOWN`, cap 50%.
    fn init_bonds(&mut self) {
        let admin = self.admin.insecure_clone();
        let (ext, tranche, pd) = (self.ext_key(), self.tranche_key(), self.program_data_key());
        let payer = self.payer.pubkey();
        self.send(
            ProgInstruction::InitBondTranche {
                coupon_bps: 0,
                util_bonus_bps: 0,
                cooldown_slots: COOLDOWN,
                cap_bps: 5_000,
            },
            vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new_readonly(self.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new_readonly(self.vault_lp, false),
                AccountMeta::new(ext, false),
                AccountMeta::new(tranche, false),
                AccountMeta::new(payer, true),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(pd, false),
            ],
            &[&admin],
        )
        .expect("107 init bond tranche");
    }

    // ── Earn (75 / 76 V22 / 77) ─────────────────────────────────────────────────────────────

    fn new_depositor(&mut self) -> Depositor {
        let kp = Keypair::new();
        self.svm.airdrop(&kp.pubkey(), 100_000_000_000).unwrap();
        let source = self.token_account(self.mint, kp.pubkey(), 1_000_000_000_000);
        let lp_ata = self.token_account(self.lp_mint, kp.pubkey(), 0);
        let dest = self.token_account(self.mint, kp.pubkey(), 0);
        let (redemption, _) = derive_lp_redemption(&self.pid, &self.registry, &kp.pubkey());
        Depositor {
            kp,
            source,
            lp_ata,
            dest,
            redemption,
        }
    }

    /// Tag 75 on the bound vault: [0..=10] + the bound tail [11] vault LP state, [12] LP, then
    /// (`Gate::With`) the gate suffix.
    fn earn_deposit(&mut self, d: &Depositor, lp: &Lp, amount: u64, gate: Gate) -> Result<(), String> {
        let mut accts = vec![
            AccountMeta::new(d.kp.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.lp_mint, false),
            AccountMeta::new(d.lp_ata, false),
            AccountMeta::new(d.source, false),
            AccountMeta::new(self.vault_token, false),
            AccountMeta::new(self.ledger, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new(self.sibling, false),
            AccountMeta::new(self.vault_lp, false),
            AccountMeta::new_readonly(lp.portfolio, false),
        ];
        Self::with_gate(&mut accts, &d.kp.pubkey(), gate);
        let kp = d.kp.insecure_clone();
        self.send(
            ProgInstruction::DepositToLpVault {
                amount: amount as u128,
                domain: DOMAIN,
            },
            accts,
            &[&kp],
        )
    }

    /// RequestRedeemLpSharesV22 (tag 76, V22 form). NO gate accounts.
    fn earn_request(&mut self, d: &Depositor, shares: u128) -> Result<(), String> {
        let kp = d.kp.insecure_clone();
        // U13 (audit2/upstream exit cap): tag 76 on a Live cooldown vault carries the pricing tail.
        let x76 = exit_cap_accts::extra(&self.svm, &self.pid, &self.registry);
        self.send(
            ProgInstruction::RequestRedeemLpSharesV22 {
                shares,
                min_payout_atoms: 1,
                keeper_ok: 0,
            },
            vec![
                AccountMeta::new(d.kp.pubkey(), true),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.lp_mint, false),
                AccountMeta::new(d.lp_ata, false),
                AccountMeta::new(self.escrow, false),
                AccountMeta::new(d.redemption, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ]
            .into_iter()
            .chain(x76)
            .collect::<Vec<_>>(),
            &[&kp],
        )
    }

    /// ExecuteRedemption (tag 77) after the bound-vault cooldown, bound tail. NO gate accounts.
    /// Returns the SPL paid to the depositor's destination.
    fn earn_execute(&mut self, d: &Depositor, lp: &Lp) -> Result<u64, String> {
        self.slot += BOUND_COOLDOWN;
        self.svm.warp_to_slot(self.slot);
        let before = self.tok(d.dest);
        let accts = vec![
            AccountMeta::new(self.payer.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(d.redemption, false),
            AccountMeta::new(self.lp_mint, false),
            AccountMeta::new(self.escrow, false),
            AccountMeta::new(self.vault_token, false),
            AccountMeta::new_readonly(self.vault_authority, false),
            AccountMeta::new(self.ledger, false),
            AccountMeta::new(d.dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.sibling, false),
            AccountMeta::new(d.kp.pubkey(), false),
            AccountMeta::new(self.vault_lp, false),
            AccountMeta::new_readonly(lp.portfolio, false),
        ];
        self.send(ProgInstruction::ExecuteRedemption { domain: DOMAIN }, accts, &[])?;
        Ok(self.tok(d.dest) - before)
    }

    // ── junior (96 / 97) ────────────────────────────────────────────────────────────────────

    /// Tag 96 (the market authority is the junior), then (`Gate::With`) the gate suffix.
    fn junior_deposit(&mut self, lp: &Lp, amount: u64, gate: Gate) -> Result<(), String> {
        let admin = self.admin.insecure_clone();
        let src = self.token_account(self.mint, admin.pubkey(), amount);
        let mut accts = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.vault_lp, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new(src, false),
            AccountMeta::new(self.vault_token, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.lev_guard_key(), false),
            AccountMeta::new(self.ext_key(), false),
        ];
        Self::with_gate(&mut accts, &admin.pubkey(), gate);
        self.send(
            ProgInstruction::DepositJuniorTranche {
                amount: amount as u128,
            },
            accts,
            &[&admin],
        )
    }

    /// Tag 97 with the ext tail and the bond tranche. NO gate accounts. Returns the SPL paid.
    fn junior_withdraw(&mut self, lp: &Lp, amount: u64) -> Result<u64, String> {
        let admin = self.admin.insecure_clone();
        let dest = self.token_account(self.mint, admin.pubkey(), 0);
        let accts = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new_readonly(self.registry, false),
            AccountMeta::new(self.vault_lp, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new_readonly(self.ledger, false),
            AccountMeta::new_readonly(self.sibling, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(self.vault_token, false),
            AccountMeta::new_readonly(self.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.ext_key(), false),
            AccountMeta::new_readonly(self.tranche_key(), false),
            AccountMeta::new(self.lev_guard_key(), false),
        ];
        self.send(
            ProgInstruction::WithdrawJuniorTranche {
                amount: amount as u128,
            },
            accts,
            &[&admin],
        )?;
        Ok(self.tok(dest))
    }

    // ── bonds (108 / 109 / 110) ─────────────────────────────────────────────────────────────

    fn new_bond_holder(&mut self) -> BondHolder {
        let kp = Keypair::new();
        self.svm.airdrop(&kp.pubkey(), 100_000_000_000).unwrap();
        let source = self.token_account(self.mint, kp.pubkey(), 1_000_000_000_000);
        let position = state::derive_bond_position(&self.pid, &self.market, &kp.pubkey()).0;
        BondHolder {
            kp,
            source,
            position,
        }
    }

    /// Tag 108, then (`Gate::With`) the gate suffix.
    fn bond_deposit(&mut self, h: &BondHolder, lp: &Lp, amount: u64, gate: Gate) -> Result<(), String> {
        let mut accts = vec![
            AccountMeta::new(h.kp.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new_readonly(self.registry, false),
            AccountMeta::new(self.vault_lp, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new(self.ledger, false),
            AccountMeta::new(self.sibling, false),
            AccountMeta::new(self.tranche_key(), false),
            AccountMeta::new(h.position, false),
            AccountMeta::new(h.source, false),
            AccountMeta::new(self.vault_token, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new(self.ext_key(), false),
            AccountMeta::new(self.lev_guard_key(), false),
        ];
        Self::with_gate(&mut accts, &h.kp.pubkey(), gate);
        let kp = h.kp.insecure_clone();
        self.send(ProgInstruction::BondDeposit { amount, min_shares: 1 }, accts, &[&kp])
    }

    /// Tag 109. NO gate accounts.
    fn bond_request(&mut self, h: &BondHolder, shares: u128) -> Result<(), String> {
        let kp = h.kp.insecure_clone();
        let tranche = self.tranche_key();
        self.send(
            ProgInstruction::BondRequestWithdraw { shares },
            vec![
                AccountMeta::new_readonly(h.kp.pubkey(), true),
                AccountMeta::new_readonly(self.market, false),
                AccountMeta::new_readonly(tranche, false),
                AccountMeta::new(h.position, false),
            ],
            &[&kp],
        )
    }

    /// Tag 110 to a fresh destination. NO gate accounts. Returns the SPL paid.
    fn bond_execute(&mut self, h: &BondHolder, lp: &Lp) -> Result<u64, String> {
        let dest = self.token_account(self.mint, h.kp.pubkey(), 0);
        let accts = vec![
            AccountMeta::new_readonly(h.kp.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new_readonly(self.registry, false),
            AccountMeta::new(self.vault_lp, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new(self.ledger, false),
            AccountMeta::new(self.sibling, false),
            AccountMeta::new(self.tranche_key(), false),
            AccountMeta::new(h.position, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(self.vault_token, false),
            AccountMeta::new_readonly(self.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.ext_key(), false),
            AccountMeta::new(self.lev_guard_key(), false),
        ];
        let kp = h.kp.insecure_clone();
        self.send(
            ProgInstruction::BondExecuteWithdraw {
                min_out: 0,
                source_domain: DOMAIN,
            },
            accts,
            &[&kp],
        )?;
        Ok(self.tok(dest))
    }

    // ── clock / mark ────────────────────────────────────────────────────────────────────────

    fn crank(&mut self, portfolio: Pubkey) -> Result<(), String> {
        let payer_key = self.payer.pubkey();
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: self.slot,
                observations: vec![CrankObservationHint {
                    asset_index: 0,
                    oracle_accounts: 0,
                }],
            },
            vec![
                AccountMeta::new(payer_key, true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
            ],
            &[],
        )
    }

    /// Hold the current mark for `n` slots (the admin is the AUTH_MARK pusher), cranking `crank`.
    fn hold(&mut self, n: u64, crank: &[Pubkey]) {
        let px = state::read_market(&self.svm.get_account(&self.market).unwrap().data)
            .unwrap()
            .1
            .assets[0]
            .effective_price;
        let admin = self.admin.insecure_clone();
        let market_id = self.market_id();
        for _ in 0..n {
            self.slot += 1;
            self.svm.warp_to_slot(self.slot);
            let seq = self.oracle_seq() + 1;
            self.send(
                ProgInstruction::PushAuthMark {
                    market_id,
                    asset_index: 0,
                    now_slot: self.slot,
                    mark_e6: px,
                    observation_sequence: seq,
                },
                vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(self.market, false),
                ],
                &[&admin],
            )
            .expect("push");
            for p in crank {
                let _ = self.crank(*p);
            }
        }
    }

    /// Advance past the bond cooldown with the mark held.
    fn wait_cooldown(&mut self, crank: &[Pubkey]) {
        self.slot += COOLDOWN as u64;
        self.svm.warp_to_slot(self.slot);
        self.hold(1, crank);
    }
}

/// The amounts every world uses: Earn 10,000, junior 3,000 (floor 20% of C = 2,000, so 1,000 is
/// withdrawable), bond 1,000 (cap 50% x (C + junior) = 6,500).
const EARN: u64 = 10_000 * U;
const JUNIOR: u64 = 3_000 * U;
const BOND: u64 = 1_000 * U;

/// A bound vault (floor 20%) with a bond tranche, funded through the gate by an allowlisted
/// Earn depositor (75), the allowlisted junior (96) and an allowlisted bond holder (108).
fn world() -> (Env, Lp, Depositor, BondHolder) {
    let mut env = Env::new();
    let lp = env.bind(2_000);
    env.init_bonds(); // before the first Earn deposit (M-2)
    let d = env.new_depositor();
    let h = env.new_bond_holder();
    let admin = env.admin.pubkey();
    for w in [d.kp.pubkey(), admin, h.kp.pubkey()] {
        env.allow(&w, 1);
    }
    env.earn_deposit(&d, &lp, EARN, Gate::With).expect("75 Earn (gated)");
    env.junior_deposit(&lp, JUNIOR, Gate::With).expect("96 junior (gated)");
    env.bond_deposit(&h, &lp, BOND, Gate::With).expect("108 bond (gated)");
    assert_eq!(env.vault_balance(), (EARN + JUNIOR + BOND) as u128);
    (env, lp, d, h)
}

/// Tags 75 / 96 / 108 on the gated build: the gate suffix is required (145), the depositor must
/// be allowlisted with `allowed = 1` (141), and the market vault must stay within the per-market
/// TVL cap after the deposit (143); with the cap raised by exactly the deposit it is admitted.
#[test]
fn beta_lp_deposits_need_the_allowlist_and_fit_the_market_cap() {
    let mut env = Env::new();
    let lp = env.bind(2_000);
    env.init_bonds();
    let d = env.new_depositor();
    let h = env.new_bond_holder();
    let junior = env.admin.pubkey();

    // ── 75 DepositToLpVault ──
    assert_err(&env.earn_deposit(&d, &lp, EARN, Gate::Without), E_GATE_INVALID, "75 without the gate suffix");
    assert_err(&env.earn_deposit(&d, &lp, EARN, Gate::With), E_NOT_ALLOWLISTED, "75, no allowlist entry");
    env.allow(&d.kp.pubkey(), 0);
    assert_err(&env.earn_deposit(&d, &lp, EARN, Gate::With), E_NOT_ALLOWLISTED, "75, entry allowed = 0");
    assert_eq!(env.vault_balance(), 0, "nothing moved by a refusal");
    env.allow(&d.kp.pubkey(), 1);
    env.earn_deposit(&d, &lp, EARN, Gate::With).expect("75 allowlisted");
    assert_eq!(env.vault_balance(), EARN as u128);

    // ── 96 DepositJuniorTranche (signed by the market authority, the junior) ──
    assert_err(&env.junior_deposit(&lp, JUNIOR, Gate::Without), E_GATE_INVALID, "96 without the gate suffix");
    assert_err(&env.junior_deposit(&lp, JUNIOR, Gate::With), E_NOT_ALLOWLISTED, "96, no allowlist entry");
    env.allow(&junior, 0);
    assert_err(&env.junior_deposit(&lp, JUNIOR, Gate::With), E_NOT_ALLOWLISTED, "96, entry allowed = 0");
    assert_eq!(env.vault_balance(), EARN as u128, "nothing moved by a refusal");
    env.allow(&junior, 1);
    env.junior_deposit(&lp, JUNIOR, Gate::With).expect("96 allowlisted");
    assert_eq!(env.vault_balance(), (EARN + JUNIOR) as u128);

    // ── 108 BondDeposit ──
    assert_err(&env.bond_deposit(&h, &lp, BOND, Gate::Without), E_GATE_INVALID, "108 without the gate suffix");
    assert_err(&env.bond_deposit(&h, &lp, BOND, Gate::With), E_NOT_ALLOWLISTED, "108, no allowlist entry");
    env.allow(&h.kp.pubkey(), 0);
    assert_err(&env.bond_deposit(&h, &lp, BOND, Gate::With), E_NOT_ALLOWLISTED, "108, entry allowed = 0");
    assert_eq!(env.vault_balance(), (EARN + JUNIOR) as u128, "nothing moved by a refusal");
    env.allow(&h.kp.pubkey(), 1);
    env.bond_deposit(&h, &lp, BOND, Gate::With).expect("108 allowlisted");
    assert_eq!(env.vault_balance(), (EARN + JUNIOR + BOND) as u128);

    // ── the per-market TVL cap (real vault balance after the deposit) ──
    let top_up = 100 * U;
    type Dep = fn(&mut Env, &Lp, &Depositor, &BondHolder, u64) -> Result<(), String>;
    let paths: [(&str, Dep); 3] = [
        ("75", |e, lp, d, _h, a| e.earn_deposit(d, lp, a, Gate::With)),
        ("96", |e, lp, _d, _h, a| e.junior_deposit(lp, a, Gate::With)),
        ("108", |e, lp, _d, h, a| e.bond_deposit(h, lp, a, Gate::With)),
    ];
    for (tag, dep) in paths {
        let bal = env.vault_balance();
        env.set_market_cap(bal);
        assert_err(&dep(&mut env, &lp, &d, &h, top_up), E_MARKET_CAP, &format!("{tag} with the market cap full"));
        assert_err(&dep(&mut env, &lp, &d, &h, 1), E_MARKET_CAP, &format!("{tag} 1 atom over the cap"));
        assert_eq!(env.vault_balance(), bal, "{tag}: nothing moved by the cap refusal");
        env.set_market_cap(bal + top_up as u128 - 1);
        assert_err(&dep(&mut env, &lp, &d, &h, top_up), E_MARKET_CAP, &format!("{tag} 1 atom over a raised cap"));
        env.set_market_cap(bal + top_up as u128);
        dep(&mut env, &lp, &d, &h, top_up).unwrap_or_else(|e| panic!("{tag} exactly at the raised cap: {e}"));
        assert_eq!(env.vault_balance(), bal + top_up as u128);
    }
}

/// The gate states the exits run under.
#[derive(Clone, Copy, Debug)]
enum State {
    Normal,
    ReduceOnly,
    Delisted,
    MarketCapFull,
    All,
}

/// Every LP-side exit -- junior withdraw (97), bond request (109) + execute (110), Earn request
/// (RequestRedeemLpSharesV22, 76) + execute (77) -- succeeds and pays out in every gate state,
/// WITHOUT any gate account. One fresh world per state; the state is applied after the world is
/// funded and before the first exit, and it is checked to be in force (a gated deposit is
/// refused in it) so no case is vacuous.
#[test]
fn beta_lp_exits_succeed_in_every_gate_state() {
    for state in [
        State::Normal,
        State::ReduceOnly,
        State::Delisted,
        State::MarketCapFull,
        State::All,
    ] {
        let (mut env, lp, d, h) = world();
        let (reduce_only, delist, cap_full) = match state {
            State::Normal => (false, false, false),
            State::ReduceOnly => (true, false, false),
            State::Delisted => (false, true, false),
            State::MarketCapFull => (false, false, true),
            State::All => (true, true, true),
        };
        if reduce_only {
            env.reduce_only_on();
        }
        if delist {
            let admin = env.admin.pubkey();
            for w in [d.kp.pubkey(), admin, h.kp.pubkey()] {
                env.allow(&w, 0);
            }
            assert_err(&env.earn_deposit(&d, &lp, U, Gate::With), E_NOT_ALLOWLISTED, &format!("[{state:?}] delisting in force"));
        }
        if cap_full {
            let bal = env.vault_balance();
            env.set_market_cap(bal);
            if !delist {
                assert_err(&env.earn_deposit(&d, &lp, U, Gate::With), E_MARKET_CAP, &format!("[{state:?}] cap full in force"));
            }
        }
        let g = env.gate();
        assert_eq!(g.flags & bg::FLAG_REDUCE_ONLY != 0, reduce_only, "[{state:?}] reduce-only flag");
        let all = [lp.portfolio];

        // junior withdraw (97), no gate accounts
        let paid_j = env
            .junior_withdraw(&lp, 500 * U)
            .unwrap_or_else(|e| panic!("[{state:?}] 97 junior withdraw refused: {e}"));
        assert!(paid_j > 0, "[{state:?}] junior paid");
        assert_eq!(paid_j, 500 * U, "[{state:?}] junior paid the requested amount");

        // bond request (109) + execute (110) after the tranche cooldown, no gate accounts
        env.bond_request(&h, BOND as u128)
            .unwrap_or_else(|e| panic!("[{state:?}] 109 bond request refused: {e}"));
        env.wait_cooldown(&all);
        let paid_b = env
            .bond_execute(&h, &lp)
            .unwrap_or_else(|e| panic!("[{state:?}] 110 bond execute refused: {e}"));
        assert!(paid_b > 0, "[{state:?}] bond paid");
        assert_eq!(paid_b, BOND, "[{state:?}] bond paid par");

        // Earn request (76 V22) + execute (77) after the bound-vault cooldown, no gate accounts
        let shares = env.tok(d.lp_ata) as u128;
        assert!(shares > 0, "[{state:?}] depositor holds shares");
        env.earn_request(&d, shares)
            .unwrap_or_else(|e| panic!("[{state:?}] 76 V22 Earn request refused: {e}"));
        let paid_s = env
            .earn_execute(&d, &lp)
            .unwrap_or_else(|e| panic!("[{state:?}] 77 Earn execute refused: {e}"));
        assert!(paid_s > 0, "[{state:?}] Earn paid");
        assert_eq!(env.tok(d.dest), paid_s, "[{state:?}] Earn paid to the depositor's destination");

        // the state is still in force after the exits
        let g = env.gate();
        assert_eq!(g.flags & bg::FLAG_REDUCE_ONLY != 0, reduce_only, "[{state:?}] reduce-only after the exits");
        if cap_full {
            assert!(env.vault_balance() < g.market_tvl_cap_atoms, "[{state:?}] exits drained the vault below the cap");
        }
    }
}

mod exit_cap_accts;
