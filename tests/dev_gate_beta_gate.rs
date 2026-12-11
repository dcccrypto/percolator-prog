// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
//! v22dev item 5 (dev-gate): the BETA GATE, driven through the REAL wrapper BPF built
//! `cargo build-sbf --features devnet,beta-gate` (copied to
//! `target/deploy/percolator_prog_beta_gate.so` by `scripts/ci-test.sh`; override with
//! `BETA_GATE_SO`) and the REAL v2.2 matcher (`V22_MATCHER_SO`, else
//! `../percolator-match/target/deploy/percolator_match.so`) in LiteSVM.
//!
//! Covers: tag 127 (gate init / limits / roles / guardian reduce-only / launch rules / SYNC) and
//! its signers; tag 128 (allowlist role); PERMISSIONLESS market creation on every InitMarket form
//! under the launch rules (fronting off, leverage / MM floors, collateral mint, per-creator and
//! deployment market limits; fix832, council prog832); a user market that trades with no admin
//! action; trader deposit allowlist + per-wallet cap (synced to real capital, anyone can sync) +
//! per-market TVL cap (real vault balance, positioned top-ups exempt); the opening-fill oracle
//! rule and the gate's per-side OI cap; the protocol reduce-only switch; the gate's tighten-only
//! staleness bound; and
//!
//!   `beta_exits_succeed_in_every_gate_state`: every exit -- reduce, close, withdraw, resolve
//!   claim (owner CloseResolved after ResolveMarket), force close (a stranger's CloseResolved
//!   after the force-close delay) and the permissionless stale resolve -- succeeds in every
//!   gate state (normal, reduce-only, delisted, wallet cap full, market cap full, oracle stale,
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
const E_MARKET_CAP: &str = "Custom(143)";
const E_REDUCE_ONLY: &str = "Custom(144)";
const E_GATE_INVALID: &str = "Custom(145)";
// 146 is RETIRED (fix832): no InitMarket form has an admin check any more.
const E_RETIRED_ADMIN_ONLY: &str = "Custom(146)";
const E_LAUNCH_RULE: &str = "Custom(147)";
const E_MARKET_LIMIT: &str = "Custom(148)";
const E_OI_CAP: &str = "Custom(149)";
const E_FEE_RAISE: &str = "Custom(150)";
const E_NOT_TERMINAL: &str = "Custom(151)";
const E_BOND_UNSETTLED: &str = "Custom(152)";
const E_NOT_EVICTABLE: &str = "Custom(153)";
/// Round 3 default creation bond (1 SOL).
const BOND: u64 = bg::BUILD_DEFAULT_CREATION_BOND_LAMPORTS;
thread_local! {
    /// Round 5: the asset capacity of the NEXT market `init_market_raw` creates (the council
    /// attacker PoC's 2-slot market) and its initial `maintenance_fee_per_slot`.
    static NEXT_CAPACITY: std::cell::Cell<usize> = const { std::cell::Cell::new(1) };
    static NEXT_MAINT_FEE: std::cell::Cell<u128> = const { std::cell::Cell::new(0) };
}
/// Placeholder in a custom InitMarket suffix: replaced by the market's `["beta_market", market]`
/// record once the market key exists.
const MARKET_REC_PLACEHOLDER: Pubkey = Pubkey::new_from_array([0xEE; 32]);

/// Fail-first runs load the PRE-round-4 gated image (`BETA_GATE_SO` = bc8d363a, the round-3
/// head): its op-4 wire has no `idle_evict_slots` field (115 + 32 x mints) and it has no op 7.
fn old_image() -> bool {
    std::env::var_os("BETA_FAIL_FIRST_OLD_SO").is_some()
}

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

fn creator_pda(creator: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[bg::CREATOR_SEED, creator.as_ref()], &percolator_prog::id()).0
}

fn market_pda(market: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[bg::MARKET_SEED, market.as_ref()], &percolator_prog::id()).0
}

/// The four InitMarket wire forms (tag 0 with no trailer, the 4-byte growth trailer, the 5-byte
/// growth + lot trailer, the combined growth + rent trailer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Plain,
    V19,
    LotV22,
    V22,
}

const ALL_FORMS: [Form; 4] = [Form::Plain, Form::V19, Form::LotV22, Form::V22];

/// What a creator sets at InitMarket (the launch rules judge these).
#[derive(Clone, Copy, Debug)]
struct MarketSpec {
    form: Form,
    initial_margin_bps: u64,
    maintenance_margin_bps: u64,
    /// `None` = the env's allowed collateral mint.
    mint: Option<Pubkey>,
    mint_decimals: u8,
    /// Round 4: the gate's fee ceiling is `BUILD_MAX_TRADING_FEE_BPS` (10%).
    max_trading_fee_bps: u64,
}

/// At the beta bounds exactly: 10x (IM 1,000 bps), MM 500 bps. A growth form's launch leverage
/// (`l_launch_x100` 1,000 = 10x) may not exceed what the IM allows.
const SPEC: MarketSpec = MarketSpec {
    form: Form::Plain,
    initial_margin_bps: 1_000,
    maintenance_margin_bps: 500,
    mint: None,
    mint_decimals: 0,
    max_trading_fee_bps: bg::BUILD_MAX_TRADING_FEE_BPS,
};

struct Lp {
    account: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
    owner: Keypair,
}

struct Trader {
    kp: Keypair,
    portfolio: Pubkey,
}

struct Env {
    svm: LiteSVM,
    program_id: Pubkey,
    payer: Keypair,
    /// The gate admin. Round 4 (council prog832r3 finding 3): NEVER the creator or the bond
    /// treasury, so a refund-to-creator assertion can fail.
    admin: Keypair,
    /// The creator (marketauth) of the CURRENT market (`Env::gated`: a wallet of its own).
    creator: Keypair,
    /// The gate's `bond_treasury` (`default_launch`): its own key, not the admin's.
    treasury: Pubkey,
    /// The protocol keeper: the gate's `mark_pusher`; every AUTH_MARK asset hands its oracle
    /// authority to it (a creator-pushed mark is refused for opens, 147).
    keeper: Keypair,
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
    /// The PLAIN devnet build is loaded (CU comparison): no gate, allowlist or suffix.
    plain: bool,
}

#[derive(Clone, Copy)]
struct Limits {
    flags: u8,
    /// Per-market TVL cap on the vault balance (`market_tvl_cap_atoms`).
    market_cap: u128,
    wallet_cap: u128,
    max_age: u64,
}

const DEFAULT_LIMITS: Limits = Limits {
    flags: 0,
    market_cap: 100 * DEPOSIT,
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
        let keeper = Keypair::new();
        let upgrade_authority = Keypair::new();
        let allowlister = Keypair::new();
        let guardian = Keypair::new();
        for k in [&payer, &admin, &keeper, &upgrade_authority, &allowlister, &guardian] {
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
        // Round 4: creator, gate admin and bond treasury are three different wallets.
        let creator = Keypair::new();
        let treasury = Pubkey::new_unique();
        svm.airdrop(&creator.pubkey(), 100_000_000_000).unwrap();
        svm.airdrop(&treasury, 1_000_000_000).unwrap();
        Self {
            svm,
            program_id,
            payer,
            admin,
            creator,
            treasury,
            keeper,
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
            plain: false,
        }
    }

    /// Gate (default limits + default launch rules) + a market + AUTH_MARK oracle handed to the
    /// keeper + tag-93 side OI cap / ext mode 1 (the pre-fix832 fixture; `beta_user_market_*`
    /// covers a market with NO tag-93 / admin step).
    fn gated() -> Self {
        let mut env = Self::bare();
        env.init_gate(DEFAULT_LIMITS).expect("init gate");
        env.set_launch(env.default_launch());
        env.init_market(true).expect("init market (permissionless)");
        env.configure_auth_mark().expect("configure auth mark");
        env.hand_oracle_to_keeper();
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

    /// Warp to `slot` and move the unix clock by `secs` (Hybrid legs age by publish time since
    /// #831 round 4).
    fn warp_secs(&mut self, slot: u64, secs: i64) {
        let mut clock = self.svm.get_sysvar::<Clock>();
        clock.slot = slot;
        clock.unix_timestamp += secs;
        self.svm.set_sysvar::<Clock>(&clock);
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
                market_tvl_cap_atoms: l.market_cap,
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
                market_tvl_cap_atoms: l.market_cap,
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
            market_cap: g.market_tvl_cap_atoms,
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
                market_tvl_cap_atoms: 0,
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
                market_tvl_cap_atoms: 0,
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
        if self.plain {
            return;
        }
        let a = self.allowlister.insecure_clone();
        self.allow_as(&a, wallet, allowed, cap).expect("allowlist");
    }

    /// The deployment's launch rules for these tests: the env mint (0 decimals) is the one
    /// collateral, the keeper pushes marks, every numeric bound = the build bound.
    fn default_launch(&self) -> bg::LaunchRules {
        let mut mints = [[0u8; 32]; bg::MAX_COLLATERAL_MINTS];
        mints[0] = self.mint.to_bytes();
        bg::LaunchRules {
            collateral_decimals: 0,
            mark_pusher: self.keeper.pubkey().to_bytes(),
            collateral_mint_count: 1,
            collateral_mints: mints,
            bond_treasury: self.treasury.to_bytes(),
            ..bg::LaunchRules::default()
        }
    }

    fn set_launch_as(&mut self, signer: &Keypair, rules: bg::LaunchRules) -> Result<u64, String> {
        let accounts = vec![
            AccountMeta::new_readonly(signer.pubkey(), true),
            AccountMeta::new(gate_pda(), false),
        ];
        if old_image() {
            // The pre-round-4 op-4 wire: no idle horizon (115 + 32 x mints).
            let mut wire = Vec::new();
            rules.encode(&mut wire);
            let mut data = vec![127u8, bg::OP_SET_LAUNCH];
            data.extend_from_slice(&wire[..114]);
            data.extend_from_slice(&wire[bg::LAUNCH_FIXED_LEN - 1..]);
            let program_id = self.program_id;
            return self.send_raw(Instruction { program_id, accounts, data }, &[signer]);
        }
        self.send(
            ProgInstruction::BetaGateSetLaunch {
                rules: Box::new(rules),
            },
            accounts,
            &[signer],
        )
    }

    fn set_launch(&mut self, rules: bg::LaunchRules) {
        let a = self.admin.insecure_clone();
        let r = self.set_launch_as(&a, rules);
        r.expect("admin sets launch rules");
    }

    /// Tag 127 op 5 SYNC, sent by `payer` only (no other signer): lower `wallet`'s counted
    /// slots to the capital of `portfolios`.
    fn sync(&mut self, wallet: &Pubkey, portfolios: &[Pubkey]) -> Result<u64, String> {
        let mut accounts = vec![AccountMeta::new(entry_pda(wallet), false)];
        accounts.extend(portfolios.iter().map(|p| AccountMeta::new_readonly(*p, false)));
        self.send(ProgInstruction::BetaGateSync, accounts, &[])
    }

    /// The trailing gate accounts a client appends: the gate, then each signer's entry.
    fn suffix(&self, signers: &[Pubkey], gate_writable: bool) -> Vec<AccountMeta> {
        if self.plain {
            return vec![];
        }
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

    /// The InitMarket suffix: the gate (w), the creator's `["beta_creator", creator]` record (w),
    /// (round 3) the market's `["beta_market", market]` record (w, receives the bond), the system
    /// program. Public, derivable accounts; nobody but the creator signs.
    fn launch_suffix(creator: &Pubkey, market: &Pubkey) -> Vec<AccountMeta> {
        vec![
            AccountMeta::new(gate_pda(), false),
            AccountMeta::new(creator_pda(creator), false),
            AccountMeta::new(market_pda(market), false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
        ]
    }

    /// The InitMarket instruction of `spec` (its wire form), for `creator`.
    fn init_market_ix(spec: &MarketSpec) -> ProgInstruction {
        // Growth forms enforce the 10^7 e6 lot-price floor and `MMR >= r_gap + liq fee`.
        let growth = spec.form != Form::Plain;
        let base = ProgInstruction::InitMarket {
            max_portfolio_assets: 1,
            h_min: 0,
            h_max: 10,
            initial_price: if growth { 10 * PRICE } else { PRICE },
            min_nonzero_mm_req: 1,
            min_nonzero_im_req: 2,
            maintenance_margin_bps: spec.maintenance_margin_bps,
            initial_margin_bps: spec.initial_margin_bps,
            max_trading_fee_bps: spec.max_trading_fee_bps,
            trade_fee_base_bps: 0,
            liquidation_fee_bps: 0,
            liquidation_fee_cap: 0,
            min_liquidation_abs: 0,
            // MM below 100% needs a price-move bound inside the engine's solvency envelope, and
            // growth needs `r_gap (400) >= 50 x max_price_move_bps_per_slot` (v22_wave_a).
            max_price_move_bps_per_slot: 4,
            max_accrual_dt_slots: 1,
            max_abs_funding_e9_per_slot: if growth { 1 } else { 0 },
            min_funding_lifetime_slots: 1,
            max_account_b_settlement_chunks: 1,
            max_bankrupt_close_chunks: 1,
            max_bankrupt_close_lifetime_slots: 100,
            maintenance_fee_per_slot: NEXT_MAINT_FEE.with(|c| c.get()),
        };
        let (r_gap, l_launch) = (400u16, 1_000u16);
        match spec.form {
            Form::Plain => base,
            Form::V19 => ProgInstruction::InitMarketV19 {
                market: Box::new(base),
                growth_r_gap_bps: r_gap,
                growth_l_launch_x100: l_launch,
            },
            Form::LotV22 => ProgInstruction::InitMarketLotV22 {
                market: Box::new(base),
                growth_r_gap_bps: r_gap,
                growth_l_launch_x100: l_launch,
                lot_exp: 1,
            },
            Form::V22 => ProgInstruction::InitMarketV22 {
                market: Box::new(base),
                growth_r_gap_bps: r_gap,
                growth_l_launch_x100: l_launch,
                lot_exp: 0,
                phase4: percolator_prog::ix::InitMarketPhase4 {
                    rent_max_e9_per_slot: 23,
                    rent_kink_bps: 5_000,
                    ..Default::default()
                },
            },
        }
    }

    /// Create a market of `spec` by `creator` with an optional raw `extra` trailer appended to the
    /// wire bytes and the given suffix (None = the launch suffix). On success it becomes the
    /// env's CURRENT market (creator, market, vault).
    fn init_market_raw(
        &mut self,
        creator: &Keypair,
        spec: MarketSpec,
        extra: &[u8],
        suffix: Option<Vec<AccountMeta>>,
    ) -> Result<u64, String> {
        let program_id = self.program_id;
        let market_kp = Keypair::new();
        let market = market_kp.pubkey();
        let mint = spec.mint.unwrap_or(self.mint);
        let vault_authority =
            Pubkey::find_program_address(&[b"vault", market.as_ref()], &program_id).0;
        let vault = canonical_vault_ata(&vault_authority, &mint);
        let acct = |data: Vec<u8>, owner: Pubkey| Account {
            lamports: 1_000_000_000,
            data,
            owner,
            executable: false,
            rent_epoch: 0,
        };
        let mut mint_data = make_mint_data();
        if spec.mint_decimals != 0 {
            let mut m = Mint::unpack(&mint_data).unwrap();
            m.decimals = spec.mint_decimals;
            Mint::pack(m, &mut mint_data).unwrap();
        }
        self.svm.set_account(mint, acct(mint_data, spl_token::ID)).unwrap();
        self.svm
            .set_account(vault, acct(make_token_data(mint, vault_authority, 0), spl_token::ID))
            .unwrap();
        self.svm
            .set_account(
                market,
                acct(
                    vec![
                        0u8;
                        state::market_account_len_for_capacity(NEXT_CAPACITY.with(|c| c.get()))
                            .unwrap()
                    ],
                    program_id,
                ),
            )
            .unwrap();
        let mut accounts = vec![
            AccountMeta::new(creator.pubkey(), true),
            AccountMeta::new(market, true),
            AccountMeta::new_readonly(mint, false),
        ];
        let suffix = match suffix {
            None => Self::launch_suffix(&creator.pubkey(), &market),
            Some(v) => v
                .into_iter()
                .map(|m| {
                    if m.pubkey == MARKET_REC_PLACEHOLDER {
                        AccountMeta::new(market_pda(&market), false)
                    } else {
                        m
                    }
                })
                .collect(),
        };
        accounts.extend(suffix);
        let mut data = Self::init_market_ix(&spec).encode();
        data.extend_from_slice(extra);
        let r = self.send_raw(
            Instruction {
                program_id,
                accounts,
                data,
            },
            &[creator, &market_kp],
        );
        if r.is_ok() {
            self.market = market;
            self.vault = vault;
            self.vault_authority = vault_authority;
            self.creator = creator.insecure_clone();
        }
        r
    }

    fn init_market_spec(&mut self, creator: &Keypair, spec: MarketSpec) -> Result<u64, String> {
        self.init_market_raw(creator, spec, &[], None)
    }

    /// `with_gate = false`: InitMarket with NO suffix at all.
    fn init_market_as(&mut self, creator: &Keypair, with_gate: bool) -> Result<u64, String> {
        let suffix = if with_gate { None } else { Some(vec![]) };
        self.init_market_raw(creator, SPEC, &[], suffix)
    }

    /// A market by the env's CREATOR (round 4: never the gate admin).
    fn init_market(&mut self, with_gate: bool) -> Result<u64, String> {
        let c = self.creator.insecure_clone();
        self.init_market_as(&c, with_gate)
    }

    fn creator_markets(&self, creator: &Pubkey) -> Option<u32> {
        let d = self.svm.get_account(&creator_pda(creator))?.data;
        if d.len() < bg::CREATOR_ACCOUNT_LEN {
            return None;
        }
        bg::CreatorRecord::decode_body(&d[bg::HEADER_LEN..]).map(|c| c.markets)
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

    /// The market creator configures AUTH_MARK (it is the asset's initial oracle authority).
    fn configure_auth_mark(&mut self) -> Result<u64, String> {
        let (now_slot, observation_sequence, market_id) =
            (self.slot(), self.seqs().oracle_observation + 1, self.market_id());
        let (admin, m) = (self.creator.insecure_clone(), self.market);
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

    /// The creator hands asset 0's oracle authority to the protocol keeper (tag 65, kind 4
    /// ORACLE; the keeper co-signs to prove control). A CREATOR action, no gate admin.
    fn hand_oracle_to_keeper(&mut self) {
        let (creator, keeper, m) = (
            self.creator.insecure_clone(),
            self.keeper.insecure_clone(),
            self.market,
        );
        let (market_id, authority_epoch) = (self.market_id(), self.seqs().authority_epoch);
        self.send(
            ProgInstruction::UpdateAssetAuthority {
                asset_index: 0,
                market_id,
                kind: 4,
                new_pubkey: keeper.pubkey().to_bytes(),
                authority_epoch,
            },
            vec![
                AccountMeta::new(creator.pubkey(), true),
                AccountMeta::new_readonly(keeper.pubkey(), true),
                AccountMeta::new(m, false),
            ],
            &[&creator, &keeper],
        )
        .expect("creator hands the oracle authority to the keeper");
    }

    /// Round 5: the keeper pushes `mark_e6`.
    fn push_auth_mark_at(&mut self, mark_e6: u64) -> Result<u64, String> {
        let (now_slot, observation_sequence, market_id) =
            (self.slot(), self.seqs().oracle_observation + 1, self.market_id());
        let (k, m) = (self.keeper.insecure_clone(), self.market);
        self.send(
            ProgInstruction::PushAuthMark { asset_index: 0, market_id, now_slot, mark_e6, observation_sequence },
            vec![AccountMeta::new(k.pubkey(), true), AccountMeta::new(m, false)],
            &[&k],
        )
    }

    /// The keeper pushes the auth mark.
    fn push_auth_mark(&mut self) {
        let (now_slot, observation_sequence, market_id) =
            (self.slot(), self.seqs().oracle_observation + 1, self.market_id());
        let (admin, m) = (self.keeper.insecure_clone(), self.market);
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
        let (admin, m) = (self.creator.insecure_clone(), self.market);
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
        let (admin, m) = (self.creator.insecure_clone(), self.market);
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

    /// An allowlisted trader with an EMPTY (flat, unfunded) portfolio.
    fn trader_without_deposit(&mut self) -> Trader {
        let kp = Keypair::new();
        self.svm.airdrop(&kp.pubkey(), 1_000_000_000).unwrap();
        self.allow(&kp.pubkey(), 1, 0);
        let portfolio = self.new_portfolio(&kp);
        Trader { kp, portfolio }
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
            owner,
        }
    }

    fn trade_cpi_with(
        &mut self,
        t: &Trader,
        lp: &Lp,
        size_q: i128,
        suffix: Vec<AccountMeta>,
    ) -> Result<u64, String> {
        self.trade_cpi_fee(t, lp, size_q, 0, suffix)
    }

    /// TradeCpi with the taker's SIGNED fee rate `fee_bps` (must cover the market base fee).
    fn trade_cpi_fee(
        &mut self,
        t: &Trader,
        lp: &Lp,
        size_q: i128,
        fee_bps: u64,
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
                fee_bps,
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

    // ── round 3: release + fee setters ──────────────────────────────────────────────────

    fn market_record(&self, market: &Pubkey) -> Option<bg::MarketRecord> {
        let a = self.svm.get_account(&market_pda(market))?;
        if a.lamports == 0 || a.data.len() < bg::MARKET_ACCOUNT_LEN {
            return None;
        }
        bg::MarketRecord::decode_body(&a.data[bg::HEADER_LEN..])
    }

    fn lamports(&self, k: &Pubkey) -> u64 {
        self.svm.get_balance(k).unwrap_or(0)
    }

    /// Tag 127 op 6 RELEASE, PERMISSIONLESS: sent by `payer` alone (no other signer).
    fn release_to(
        &mut self,
        market: Pubkey,
        creator: Pubkey,
        treasury: Pubkey,
    ) -> Result<u64, String> {
        let program_id = self.program_id;
        self.send_raw(
            Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(gate_pda(), false),
                    AccountMeta::new_readonly(market, false),
                    AccountMeta::new(market_pda(&market), false),
                    AccountMeta::new(creator_pda(&creator), false),
                    AccountMeta::new(creator, false),
                    AccountMeta::new(treasury, false),
                ],
                data: vec![127, bg::OP_RELEASE],
            },
            &[],
        )
    }

    fn release(&mut self, market: Pubkey, creator: Pubkey) -> Result<u64, String> {
        let treasury = self.treasury;
        self.release_to(market, creator, treasury)
    }

    /// Round 4: tag 127 op 7 EVICT, PERMISSIONLESS: sent by `payer` alone (no other signer).
    fn evict_to(&mut self, market: Pubkey, creator: Pubkey, treasury: Pubkey) -> Result<u64, String> {
        let program_id = self.program_id;
        self.send_raw(
            Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(gate_pda(), false),
                    AccountMeta::new(market, false),
                    AccountMeta::new(market_pda(&market), false),
                    AccountMeta::new(creator_pda(&creator), false),
                    AccountMeta::new(creator, false),
                    AccountMeta::new(treasury, false),
                ],
                data: vec![127, bg::OP_EVICT],
            },
            &[],
        )
    }

    fn evict(&mut self, market: Pubkey, creator: Pubkey) -> Result<u64, String> {
        let treasury = self.treasury;
        self.evict_to(market, creator, treasury)
    }

    /// Round 4: CloseSlab of the CURRENT market by its creator (marketauth), sweeping into a
    /// fresh token account of the creator; `with_record` appends the market's
    /// `["beta_market", market]` record (the gated build requires it, LAST).
    fn close_slab(&mut self, with_record: bool) -> Result<u64, String> {
        let c = self.creator.insecure_clone();
        let dst = self.new_token(&c.pubkey(), 0);
        let authority_epoch = self.seqs().authority_epoch;
        let (m, v, va, mint) = (self.market, self.vault, self.vault_authority, self.mint);
        let mut accounts = vec![
            AccountMeta::new(c.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new(v, false),
            AccountMeta::new_readonly(va, false),
            AccountMeta::new(dst, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(mint, false),
        ];
        if with_record {
            accounts.push(AccountMeta::new(market_pda(&m), false));
        }
        self.send(ProgInstruction::CloseSlab { authority_epoch }, accounts, &[&c])
    }

    /// Round 4: tag 51 UpdateBackingFeePolicy on asset 0's `domain` (0 long, 1 short) by the
    /// asset's insurance authority `ins` (see `place_insurance_authority`).
    fn set_backing_fee(&mut self, ins: &Keypair, domain: u16, fee_bps: u16) -> Result<u64, String> {
        let (c, m, market_id) = (ins.insecure_clone(), self.market, self.market_id());
        let seqs = self.seqs();
        let policy_sequence = if domain % 2 == 0 { seqs.backing_fee_long } else { seqs.backing_fee_short } + 1;
        self.send(
            ProgInstruction::UpdateBackingFeePolicy {
                domain,
                market_id,
                fee_bps,
                insurance_share_bps: 0,
                policy_sequence,
            },
            vec![AccountMeta::new(c.pubkey(), true), AccountMeta::new(m, false)],
            &[&c],
        )
    }

    /// Make `m` (a market of this env's mint) the CURRENT market (its vault and authority).
    fn select_market(&mut self, m: Pubkey) {
        let va = Pubkey::find_program_address(&[b"vault", m.as_ref()], &self.program_id).0;
        self.market = m;
        self.vault_authority = va;
        self.vault = canonical_vault_ata(&va, &self.mint);
    }

    /// Test-only: place a signable key as asset 0's insurance authority. In production it is the
    /// market's stake `vault_auth` (FROZEN at InitMarket, authfreeze-d5d3ee7), which signs
    /// `UpdateBackingFeePolicy` by CPI; the beta fee rule judges the change, not the signer.
    fn place_insurance_authority(&mut self, k: &Pubkey) {
        let m = self.market;
        let mut acct = self.svm.get_account(&m).unwrap();
        let mut profile = state::read_asset_oracle_profile(&acct.data, 0).unwrap();
        profile.insurance_authority = k.to_bytes();
        state::write_asset_oracle_profile(&mut acct.data, 0, &profile).unwrap();
        self.svm.set_account(m, acct).unwrap();
    }

    /// ClosePortfolio by its owner (after its claims are settled).
    fn close_portfolio(&mut self, owner: &Keypair, portfolio: Pubkey) -> Result<u64, String> {
        let (portfolio_id, expected_sequence, position_epoch) = self.identity(portfolio);
        let m = self.market;
        self.send(
            ProgInstruction::ClosePortfolio {
                portfolio_id,
                expected_sequence,
                position_epoch,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
            ],
            &[owner],
        )
    }

    fn market_mode(&self, market: &Pubkey) -> u8 {
        state::read_market_config_mode_and_capacity(&self.svm.get_account(market).unwrap().data)
            .map(|r| match r.1 {
                percolator::MarketModeV16::Live => 0,
                _ => 1,
            })
            .unwrap()
    }

    /// Tag 55 by the current market's creator (marketauth).
    fn set_trade_fee(&mut self, bps: u64) -> Result<u64, String> {
        let (c, m) = (self.creator.insecure_clone(), self.market);
        let seq = self.seqs().trade_fee + 1;
        self.send(
            ProgInstruction::UpdateTradeFeePolicy {
                trade_fee_base_bps: bps,
                policy_sequence: seq,
            },
            vec![AccountMeta::new(c.pubkey(), true), AccountMeta::new(m, false)],
            &[&c],
        )
    }

    /// Tag 88 by the current market's creator (marketauth).
    fn set_maintenance_fee(&mut self, per_slot: u128) -> Result<u64, String> {
        let (c, m) = (self.creator.insecure_clone(), self.market);
        self.send(
            ProgInstruction::UpdateMaintenanceFeePerSlot {
                maintenance_fee_per_slot: per_slot,
            },
            vec![AccountMeta::new(c.pubkey(), true), AccountMeta::new(m, false)],
            &[&c],
        )
    }

    fn trade_fee_base(&self) -> u64 {
        state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
            .0
            .trade_fee_base_bps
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
    assert_eq!(g.market_tvl_cap_atoms, DEFAULT_LIMITS.market_cap);
    assert_eq!(g.default_wallet_cap_atoms, DEFAULT_LIMITS.wallet_cap);
    assert_eq!(g.markets_live, 0);
    assert_eq!(g.launch, bg::LaunchRules::default(), "launch rules start empty");
    assert_eq!(
        env.svm.get_account(&gate_pda()).unwrap().data.len(),
        bg::GATE_ACCOUNT_LEN
    );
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
            market_tvl_cap_atoms: 1,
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
    l.market_cap = 5;
    assert_err(&env.set_limits_as(&guardian, l), E_UNAUTHORIZED, "guardian sets limits");
    assert_err(&env.set_limits_as(&allowlister, l), E_UNAUTHORIZED, "allowlister sets limits");
    env.set_limits_as(&admin, l).expect("admin sets limits");
    assert_eq!(env.gate().market_tvl_cap_atoms, 5);
    // Launch rules: admin only, validated.
    let rules = env.default_launch();
    assert_err(&env.set_launch_as(&guardian, rules), E_UNAUTHORIZED, "guardian sets launch rules");
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert_err(&env.set_launch_as(&stranger, rules), E_UNAUTHORIZED, "stranger sets launch rules");
    let mut manual = rules;
    manual.allowed_oracle_modes = 1; // bit 0 = Manual: never allowed
    assert_err(&env.set_launch_as(&admin, manual), E_GATE_INVALID, "Manual oracle mode");
    let mut dup = rules;
    dup.collateral_mint_count = 2;
    dup.collateral_mints[1] = dup.collateral_mints[0];
    assert_err(&env.set_launch_as(&admin, dup), E_GATE_INVALID, "duplicate collateral mint");
    env.set_launch_as(&admin, rules).expect("admin sets launch rules");
    assert_eq!(env.gate().launch, rules);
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
// PERMISSIONLESS market creation under launch rules (council prog832 finding 1).
// ─────────────────────────────────────────────────────────────────────────────────────────

/// A random wallet that is neither the gate admin nor allowlisted.
fn stranger(env: &mut Env) -> Keypair {
    let k = Keypair::new();
    env.svm.airdrop(&k.pubkey(), 10_000_000_000).unwrap();
    k
}

#[test]
fn beta_init_market_is_permissionless_on_every_form() {
    let mut env = Env::bare();
    env.init_gate(DEFAULT_LIMITS).unwrap();
    env.set_launch(env.default_launch());
    let alice = stranger(&mut env);
    assert!(env.entry(&alice.pubkey()).is_none(), "alice is not allowlisted");
    // Three forms by ONE random wallet (the per-creator limit is 3).
    for (n, form) in [Form::Plain, Form::V19, Form::LotV22].into_iter().enumerate() {
        let r = env.init_market_spec(&alice, MarketSpec { form, ..SPEC });
        assert!(
            r.as_ref().map(|_| true).unwrap_or_else(|e| !e.contains(E_RETIRED_ADMIN_ONLY)),
            "{form:?}: 146 is retired"
        );
        r.unwrap_or_else(|e| panic!("{form:?}: a non-admin creates a market: {e}"));
        // Council prog832r3 skeptic LOW: every form creates the bonded market record.
        let m = env.market;
        let rec = env.market_record(&m).unwrap_or_else(|| panic!("{form:?}: market record"));
        assert_eq!((rec.creator, rec.bond_lamports), (alice.pubkey().to_bytes(), BOND), "{form:?}");
        assert!(env.lamports(&market_pda(&m)) >= BOND, "{form:?}: the record holds the bond");
        assert_eq!(env.creator_markets(&alice.pubkey()), Some(n as u32 + 1), "{form:?}");
        assert_eq!(env.gate().markets_live, n as u32 + 1, "{form:?}");
    }
    // The fourth form by a second random wallet.
    let bob = stranger(&mut env);
    env.init_market_spec(&bob, MarketSpec { form: Form::V22, ..SPEC })
        .unwrap_or_else(|e| panic!("V22: a non-admin creates a market: {e}"));
    let m = env.market;
    assert_eq!(env.market_record(&m).map(|r| r.bond_lamports), Some(BOND), "V22: bonded record");
    assert_eq!(env.creator_markets(&bob.pubkey()), Some(1));
    // ...and bob can also use every other form (each its own market).
    for form in [Form::Plain, Form::V19] {
        env.init_market_spec(&bob, MarketSpec { form, ..SPEC })
            .unwrap_or_else(|e| panic!("{form:?} by bob: {e}"));
    }
    assert_eq!(env.gate().markets_live, 6);
    // The gate admin is just another creator: no special path.
    let admin = env.admin.insecure_clone();
    env.init_market_spec(&admin, SPEC).expect("admin creates like anyone");
    assert_eq!(env.creator_markets(&admin.pubkey()), Some(1));
}

#[test]
fn beta_init_market_needs_the_public_suffix_not_an_admin() {
    // DECISION (fix832): the gated build requires the PUBLIC gate suffix (anyone derives and
    // appends it, no signature but the creator's) so the launch rules cannot be skipped by
    // leaving it off. Missing / malformed suffix = 145 (a client bug), never an admin check.
    let mut env = Env::bare();
    let carol = stranger(&mut env);
    assert_err(&env.init_market_as(&carol, true), E_GATE_INVALID, "gate not initialised yet");
    env.init_gate(DEFAULT_LIMITS).unwrap();
    assert_err(
        &env.init_market_as(&carol, true),
        E_LAUNCH_RULE,
        "launch rules not configured yet (no collateral mint allowed)",
    );
    env.set_launch(env.default_launch());
    assert_err(&env.init_market_as(&carol, false), E_GATE_INVALID, "no suffix at all");
    let only_gate = vec![AccountMeta::new(gate_pda(), false)];
    assert_err(
        &env.init_market_raw(&carol, SPEC, &[], Some(only_gate)),
        E_GATE_INVALID,
        "gate without the creator record",
    );
    let wrong_record = vec![
        AccountMeta::new(gate_pda(), false),
        AccountMeta::new(creator_pda(&Pubkey::new_unique()), false),
        AccountMeta::new(MARKET_REC_PLACEHOLDER, false),
        AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
    ];
    assert_err(
        &env.init_market_raw(&carol, SPEC, &[], Some(wrong_record)),
        E_GATE_INVALID,
        "someone else's creator record",
    );
    env.init_market_as(&carol, true).expect("with the public suffix");
}

#[test]
fn beta_launch_rules_refuse_out_of_bound_parameters_on_every_form() {
    let mut env = Env::bare();
    env.init_gate(DEFAULT_LIMITS).unwrap();
    env.set_launch(env.default_launch());
    let dave = stranger(&mut env);
    let foreign_mint = Pubkey::new_unique();
    for form in ALL_FORMS {
        let base = MarketSpec { form, ..SPEC };
        let cases = [
            (MarketSpec { initial_margin_bps: 999, ..base }, "leverage above 10x (IM 999 bps)"),
            (MarketSpec { maintenance_margin_bps: 499, ..base }, "MM below 5%"),
            (MarketSpec { mint: Some(foreign_mint), ..base }, "collateral mint not allowed"),
            (MarketSpec { mint_decimals: 6, ..base }, "collateral decimals differ"),
        ];
        for (spec, what) in cases {
            assert_err(&env.init_market_spec(&dave, spec), E_LAUNCH_RULE, &format!("{form:?}: {what}"));
        }
        // Insurance fronting can never be switched on by a creator: a `max_front_bps` trailer
        // (prog#820's u16, here 50 bps) is refused on every form and no market is created.
        let before = env.gate().markets_live;
        let r = env.init_market_raw(&dave, base, &50u16.to_le_bytes(), None);
        match &r {
            Err(e) => assert!(
                e.contains("InvalidInstructionData") || e.contains(E_LAUNCH_RULE),
                "{form:?}: fronting refused, got {e}"
            ),
            Ok(_) => panic!("{form:?}: a market was created with max_front_bps = 50"),
        }
        assert_eq!(env.gate().markets_live, before, "{form:?}: nothing created");
    }
    assert_eq!(env.creator_markets(&dave.pubkey()), None, "no refused launch counted");
    // The admin can TIGHTEN a bound...
    let mut tight = env.default_launch();
    tight.min_initial_margin_bps = 2_000;
    env.set_launch(tight);
    assert_err(
        &env.init_market_spec(&dave, MarketSpec { initial_margin_bps: 1_999, ..SPEC }),
        E_LAUNCH_RULE,
        "tightened to 5x",
    );
    env.init_market_spec(&dave, MarketSpec { initial_margin_bps: 2_000, ..SPEC })
        .expect("at the tightened bound");
    // ...but never loosen one below the build bound.
    let mut loose = env.default_launch();
    loose.min_initial_margin_bps = 1;
    loose.min_maintenance_margin_bps = 1;
    env.set_launch(loose);
    assert_err(
        &env.init_market_spec(&dave, MarketSpec { initial_margin_bps: 999, ..SPEC }),
        E_LAUNCH_RULE,
        "a looser stored value still reads as the build bound",
    );
}

#[test]
fn beta_creator_and_deployment_market_limits_hold() {
    let mut env = Env::bare();
    env.init_gate(DEFAULT_LIMITS).unwrap();
    env.set_launch(env.default_launch());
    let erin = stranger(&mut env);
    for i in 0..bg::BUILD_MAX_MARKETS_PER_CREATOR {
        env.init_market_as(&erin, true)
            .unwrap_or_else(|e| panic!("market {i}: {e}"));
    }
    assert_err(&env.init_market_as(&erin, true), E_MARKET_LIMIT, "4th market by one creator");
    assert_eq!(env.creator_markets(&erin.pubkey()), Some(bg::BUILD_MAX_MARKETS_PER_CREATOR));
    // The admin cannot loosen the per-creator limit above the build bound...
    let mut r = env.default_launch();
    r.max_markets_per_creator = 99;
    env.set_launch(r);
    assert_err(&env.init_market_as(&erin, true), E_MARKET_LIMIT, "cannot be loosened");
    // ...but can tighten it, and the deployment total.
    let frank = stranger(&mut env);
    r.max_markets_per_creator = 1;
    env.set_launch(r);
    env.init_market_as(&frank, true).expect("frank's first");
    assert_err(&env.init_market_as(&frank, true), E_MARKET_LIMIT, "tightened to 1 per creator");
    r.max_markets_total = env.gate().markets_live; // = 4: full
    env.set_launch(r);
    let gina = stranger(&mut env);
    assert_err(&env.init_market_as(&gina, true), E_MARKET_LIMIT, "deployment total reached");
    r.max_markets_total = env.gate().markets_live + 1;
    env.set_launch(r);
    env.init_market_as(&gina, true).expect("room for one more");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// A user market trades with NO admin action (council prog832 finding 2).
// ─────────────────────────────────────────────────────────────────────────────────────────
#[test]
fn beta_user_market_trades_without_any_admin_action() {
    // Deployment (once, before any market): the upgrade authority creates the gate and the
    // admin sets the launch rules. Users are on the allowlist (the waitlist). Nothing after that
    // is an admin action: no tag 93, no per-market approval.
    let mut env = Env::bare();
    env.init_gate(DEFAULT_LIMITS).unwrap();
    env.set_launch(env.default_launch());
    let hank = stranger(&mut env);
    env.init_market_spec(&hank, SPEC).expect("hank launches a market");
    env.configure_auth_mark().expect("hank configures AUTH_MARK");
    let limits = state::read_asset_risk_limits(&env.svm.get_account(&env.market).unwrap().data, 0)
        .unwrap();
    assert_eq!(limits.side_oi_cap_q, 0, "no tag-93 cap was ever set on this market");
    let lp = env.lp();
    let a = env.trader();
    // While hank pushes his own marks the market cannot be OPENED on (147): a creator-pushed
    // price is not an allowed oracle on the beta.
    let (now_slot, seq, market_id) = (env.slot(), env.seqs().oracle_observation + 1, env.market_id());
    let m = env.market;
    env.send(
        ProgInstruction::PushAuthMark {
            asset_index: 0,
            market_id,
            now_slot,
            mark_e6: PRICE,
            observation_sequence: seq,
        },
        vec![AccountMeta::new(hank.pubkey(), true), AccountMeta::new(m, false)],
        &[&hank],
    )
    .expect("creator push (allowed by the program, not by the gate for opens)");
    assert_err(&env.open(&a, &lp, 2 * Q), E_LAUNCH_RULE, "creator-pushed mark");
    // hank hands the oracle to the protocol keeper (his own action) and the keeper pushes.
    env.hand_oracle_to_keeper();
    env.push_auth_mark();
    let cu = env.open(&a, &lp, 2 * Q).expect("a fresh user market trades, no admin step");
    println!("CU gated open on a user market: {cu}");
    assert_eq!(env.pos(a.portfolio), 2 * Q);
    env.trade_bare(&a, &lp, -2 * Q).expect("and closes with no gate accounts");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Deposits: allowlist, per-wallet cap (state-synced), per-market TVL cap.
// ─────────────────────────────────────────────────────────────────────────────────────────
#[test]
fn beta_deposit_allowlist_wallet_cap_market_cap_and_sync() {
    let mut env = Env::gated();
    let u = Keypair::new();
    env.svm.airdrop(&u.pubkey(), 1_000_000_000).unwrap();
    let p = env.new_portfolio(&u);
    // Not allowlisted.
    assert_err(&env.deposit(&u, p, 1), E_NOT_ALLOWLISTED, "no entry");
    let r = env.deposit_with(&u, p, 1, vec![]);
    assert_err(&r, E_GATE_INVALID, "no gate account at all");
    env.allow(&u.pubkey(), 0, 0);
    assert_err(&env.deposit(&u, p, 1), E_NOT_ALLOWLISTED, "allowed = 0 (flat portfolio)");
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
    let e = env.entry(&u.pubkey()).unwrap();
    assert_eq!(e.deposited_atoms, 1_000);
    assert_eq!(e.slot_of(&p.to_bytes()).map(|i| e.slots[i].counted), Some(1_000));
    let t = Trader {
        kp: u.insecure_clone(),
        portfolio: p,
    };
    // A withdraw WITHOUT the gate accounts succeeds; the counter is stale until the next touch...
    env.withdraw(&t, 100, false).expect("withdraw without gate accounts");
    assert_eq!(env.entry(&u.pubkey()).unwrap().deposited_atoms, 1_000);
    // ...and the next deposit into the portfolio syncs it to the real capital (900) first.
    env.deposit(&u, p, 100).expect("synced: the withdrawn 100 is room again");
    assert_err(&env.deposit(&u, p, 1), E_WALLET_CAP, "full again (real money)");
    // With the gate accounts a withdraw syncs on the spot.
    env.withdraw(&t, 300, true).expect("withdraw with gate accounts");
    assert_eq!(env.entry(&u.pubkey()).unwrap().deposited_atoms, 700);
    env.deposit(&u, p, 300).expect("room again");
    // ANYONE can sync a stale counter (tag 127 op 5, no signer but the fee payer).
    env.withdraw(&t, 500, false).expect("withdraw without gate accounts");
    assert_eq!(env.entry(&u.pubkey()).unwrap().deposited_atoms, 1_000);
    env.sync(&u.pubkey(), &[p]).expect("permissionless sync");
    assert_eq!(env.entry(&u.pubkey()).unwrap().deposited_atoms, 500);
    assert_err(&env.sync(&u.pubkey(), &[Pubkey::new_unique()]), E_GATE_INVALID, "not one of the slots");
    // The wallet cap spans the wallet's portfolios.
    let p2 = env.new_portfolio(&u);
    env.deposit(&u, p2, 500).expect("second portfolio, at the cap");
    assert_err(&env.deposit(&u, p2, 1), E_WALLET_CAP, "cap across portfolios");
    // Per-market TVL cap: on the REAL vault balance after the deposit.
    env.allow(&u.pubkey(), 1, 10 * DEPOSIT);
    let vault_now = env.token(&env.vault.clone()) as u128;
    let mut l = env.current_limits();
    l.market_cap = vault_now;
    env.set_limits(l);
    assert_err(&env.deposit(&u, p, 1), E_MARKET_CAP, "one atom over the market cap");
    l.market_cap = vault_now + 5;
    env.set_limits(l);
    env.deposit(&u, p, 5).expect("exactly at the market cap");
    assert_err(&env.deposit(&u, p, 1), E_MARKET_CAP, "full again");
    // A withdraw frees real room in the vault.
    env.withdraw(&t, 5, false).expect("withdraw");
    env.deposit(&u, p, 5).expect("room from the withdraw");
}

/// Council prog832 attacker PoC `attacker_poc_global_cap_grief_by_withdraw_without_gate`, turned
/// around: the same Deposit / Withdraw-without-the-gate cycle can no longer hold any cap, and a
/// positioned trader's margin rescue top-up is not refused by the market cap.
#[test]
fn beta_cap_counters_cannot_be_filled_for_free() {
    let mut env = Env::gated();
    let lp = env.lp();
    let victim = env.trader(); // allowlisted, DEPOSIT in, default wallet cap 2 * DEPOSIT
    env.push_auth_mark();
    env.open(&victim, &lp, 5 * Q).expect("victim opens");
    // Tight beta market cap: what is in now + 2 * DEPOSIT of room.
    let vault0 = env.token(&env.vault.clone()) as u128;
    let mut l = env.current_limits();
    l.market_cap = vault0 + 2 * DEPOSIT;
    env.set_limits(l);
    // Attacker: an ordinary allowlisted wallet cycling Deposit / Withdraw-without-the-gate.
    let atk = Keypair::new();
    env.svm.airdrop(&atk.pubkey(), 1_000_000_000).unwrap();
    env.allow(&atk.pubkey(), 1, 0);
    let ap = env.new_portfolio(&atk);
    let at = Trader { kp: atk.insecure_clone(), portfolio: ap };
    for i in 0..4 {
        env.deposit(&atk, ap, DEPOSIT)
            .unwrap_or_else(|e| panic!("attacker deposit {i}: never stuck by its own phantom: {e}"));
        env.withdraw(&at, DEPOSIT, false).expect("attacker withdraw WITHOUT gate accounts");
    }
    // The attacker holds nothing; at most its LAST deposit is still counted (stale), and the
    // market vault is back where it was: the market cap measures real money only.
    assert!(env.entry(&atk.pubkey()).unwrap().deposited_atoms <= DEPOSIT);
    assert_eq!(env.token(&env.vault.clone()) as u128, vault0);
    // Anyone clears the stale count.
    env.sync(&atk.pubkey(), &[ap]).expect("permissionless sync");
    assert_eq!(env.entry(&atk.pubkey()).unwrap().deposited_atoms, 0);
    // A fresh allowlisted user still has the full real room.
    let fresh = Keypair::new();
    env.svm.airdrop(&fresh.pubkey(), 1_000_000_000).unwrap();
    env.allow(&fresh.pubkey(), 1, 0);
    let fp = env.new_portfolio(&fresh);
    env.deposit(&fresh, fp, 2 * DEPOSIT).expect("fresh user fills the real room");
    assert_err(&env.deposit(&fresh, fp, 1), E_WALLET_CAP, "wallet cap (2 * DEPOSIT)");
    let other = env.trader_without_deposit();
    assert_err(&env.deposit(&other.kp, other.portfolio, 1), E_MARKET_CAP, "market full (real money)");
    // Round 5 (RC5-2): the positioned victim is well above its initial margin, so a top-up is
    // new money and the full market refuses it like any other deposit (a margin RESCUE below
    // IM, up to the requirement at the last-seen price, is never refused: `beta_r5_margin_rescue_within_im_is_never_refused`).
    assert_err(&env.deposit(&victim.kp, victim.portfolio, 1), E_MARKET_CAP, "above IM: new money");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Opens: allowlist, reduce-only, gate account, oracle rule, OI cap, staleness (tighten-only).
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
    // fix832: an UNSET tag-93 side OI cap no longer blocks opens (the gate cap applies).
    env.set_risk_limits(0, 1);
    env.open(&a, &lp, Q).expect("open with no tag-93 side OI cap");
    env.open(&a, &lp, -Q).expect("reduce with no tag-93 side OI cap");
    // The gate's per-side OI cap (149): long OI is A's 3; cap it at 4.
    assert_eq!(env.pos(a.portfolio), 3 * Q);
    let mut r = env.default_launch();
    r.side_oi_cap_q = 4 * POS_SCALE;
    env.set_launch(r);
    assert_err(&env.open(&a, &lp, 2 * Q), E_OI_CAP, "long OI 5 > gate cap 4");
    env.open(&a, &lp, Q).expect("long OI 4 = gate cap");
    assert_err(&env.open(&a, &lp, Q), E_OI_CAP, "cap full");
    env.open(&a, &lp, -Q).expect("reduce at a full OI cap");
    // ...and a tag-93 cap still tightens it further.
    env.set_risk_limits(3 * POS_SCALE, 1);
    assert!(env.open(&a, &lp, Q).is_err(), "tag-93 cap 3 refuses (engine)");
    env.set_risk_limits(1_000 * POS_SCALE, 1);
    env.set_launch(env.default_launch());
    // Oracle rule (147): a mark pushed by anyone but the gate's mark_pusher is not openable.
    let mut r = env.default_launch();
    r.mark_pusher = Pubkey::new_unique().to_bytes();
    env.set_launch(r);
    assert_err(&env.open(&a, &lp, Q), E_LAUNCH_RULE, "mark not pushed by the gate's keeper");
    env.open(&a, &lp, -Q).expect("reduce on a disallowed oracle");
    let mut r = env.default_launch();
    r.allowed_oracle_modes = 1 << bg::ORACLE_MODE_HYBRID;
    env.set_launch(r);
    assert_err(&env.open(&a, &lp, Q), E_LAUNCH_RULE, "AUTH_MARK no longer allowed");
    env.set_launch(env.default_launch());
    env.open(&a, &lp, Q).expect("allowed again");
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
    MarketCapFull,
    OracleStale,
    OiCapFull,
    All,
}

const ALL_STATES: [GateState; 8] = [
    GateState::Normal,
    GateState::ReduceOnly,
    GateState::Delisted,
    GateState::WalletCapFull,
    GateState::MarketCapFull,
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
            // The cap is full for NEW money (a flat portfolio of A's); round 5: a margin
            // rescue of A's positioned portfolio below IM is still admitted.
            let flat = env.new_portfolio(&a.kp);
            assert_err(&env.deposit(&a.kp, flat, 1), E_WALLET_CAP, "A's cap is full");
        }
        GateState::MarketCapFull => {
            let mut l = env.current_limits();
            l.market_cap = env.token(&env.vault.clone()) as u128;
            env.set_limits(l);
            let c = env.trader_without_deposit();
            assert_err(&env.deposit(&c.kp, c.portfolio, 1), E_MARKET_CAP, "market cap is full");
        }
        GateState::OracleStale => {
            let s = env.last_good_oracle_slot() + 1_000;
            env.warp(s);
        }
        GateState::OiCapFull => {
            // The GATE's side OI cap (no tag-93 step): long OI is exactly A's 5.
            let mut r = env.default_launch();
            r.side_oi_cap_q = 5 * POS_SCALE;
            env.set_launch(r);
        }
    };
    if let GateState::All = s {
        for x in [
            // Order matters only for the setup assertions: the market cap is checked after the
            // wallet cap; WalletCapFull re-allows the wallet with a cap, so Delisted comes after.
            GateState::MarketCapFull,
            GateState::WalletCapFull,
            GateState::Delisted,
            GateState::ReduceOnly,
            GateState::OiCapFull,
        ] {
            apply(&mut env, x);
        }
        // Reduce-only is the first gate check: 144 (asserted before the oracle goes stale,
        // after which the matcher's own mark-age check answers first).
        assert_err(&env.open(&a, &lp, Q), E_REDUCE_ONLY, "All (before stale)");
        apply(&mut env, GateState::OracleStale);
    } else {
        apply(&mut env, s);
    }
    // The state really refuses opens, with ITS error (council prog832: not a bare is_err).
    let r = env.open(&a, &lp, Q);
    match s {
        GateState::Normal | GateState::WalletCapFull | GateState::MarketCapFull => {
            r.unwrap_or_else(|e| panic!("{s:?}: opens still work: {e}"));
            env.trade_bare(&a, &lp, -Q).unwrap();
        }
        GateState::ReduceOnly => assert_err(&r, E_REDUCE_ONLY, &format!("{s:?}")),
        GateState::Delisted => assert_err(&r, E_NOT_ALLOWLISTED, &format!("{s:?}")),
        GateState::OiCapFull => assert_err(&r, E_OI_CAP, &format!("{s:?}")),
        GateState::OracleStale | GateState::All => {
            // Stale mark: the matcher (ext mode 1) checks the mark age inside the CPI (its
            // Custom(8002)) before the wrapper's post-check (140) runs; either way it is the
            // staleness refusal.
            let e = r.expect_err("stale open refused");
            assert!(
                e.contains(E_STALE_OPEN) || e.contains("InstructionError(2, Custom(8002))"),
                "{s:?}: stale open refused, got {e}"
            );
        }
    }
    (env, lp, a, b)
}

#[test]
fn beta_exits_succeed_in_every_gate_state() {
    for s in ALL_STATES {
        // 0. Round 5 (RC5-2): a margin RESCUE (up to the initial margin) is never refused in
        //    any gate state (the requirement at the last-seen price; a larger deposit is refused whole): `beta_r5_margin_rescue_within_im_is_never_refused` (every cap shut,
        //    delisted, reduce-only, no suffix). A top-up ABOVE IM is new money and is capped.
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

        // 4. resolve claim: the creator resolves, each owner claims (A flat, B with a position).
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
        market_tvl_cap_atoms: u128::MAX - 1,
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
            market_tvl_cap_atoms: if op == bg::OP_SET_LIMITS { 9 } else { 0 },
            default_wallet_cap_atoms: if op == bg::OP_SET_LIMITS { 8 } else { 0 },
            max_open_oracle_age_slots: if op == bg::OP_SET_LIMITS { 3 } else { 0 },
        };
        let b = ix.encode();
        assert_eq!(b.len(), 2 + len, "op {op}");
        assert_eq!(ProgInstruction::decode(&b).unwrap().encode(), b, "op {op}");
    }
    // op 4 SET_LAUNCH: 115 (round 3: + bond u64 + bond treasury [32]) + 32 x mints; op 5 SYNC
    // and op 6 RELEASE: no payload.
    let mut rules = bg::LaunchRules {
        min_initial_margin_bps: 1_500,
        side_oi_cap_q: 77,
        mark_pusher: [9; 32],
        collateral_mint_count: 2,
        ..bg::LaunchRules::default()
    };
    rules.collateral_mints[0] = [1; 32];
    rules.collateral_mints[1] = [2; 32];
    let b = ProgInstruction::BetaGateSetLaunch { rules: Box::new(rules) }.encode();
    assert_eq!(b.len(), 2 + bg::LAUNCH_FIXED_LEN + 64); // round 4: 123 + 32 x mints
    assert_eq!(ProgInstruction::decode(&b).unwrap().encode(), b);
    let mut long = b.clone();
    long.push(0);
    assert!(ProgInstruction::decode(&long).is_err(), "op 4 trailing byte refused");
    assert!(ProgInstruction::decode(&b[..b.len() - 1]).is_err(), "op 4 short refused");
    assert_eq!(ProgInstruction::BetaGateSync.encode(), vec![127, 5]);
    assert_eq!(ProgInstruction::decode(&[127, 5]).unwrap(), ProgInstruction::BetaGateSync);
    assert!(ProgInstruction::decode(&[127, 5, 0]).is_err(), "op 5 takes no payload");
    assert_eq!(ProgInstruction::BetaGateRelease.encode(), vec![127, 6]);
    assert_eq!(ProgInstruction::decode(&[127, 6]).unwrap(), ProgInstruction::BetaGateRelease);
    assert!(ProgInstruction::decode(&[127, 6, 0]).is_err(), "op 6 takes no payload");
    assert_eq!(ProgInstruction::BetaGateEvict.encode(), vec![127, 7]);
    assert_eq!(ProgInstruction::decode(&[127, 7]).unwrap(), ProgInstruction::BetaGateEvict);
    assert!(ProgInstruction::decode(&[127, 7, 0]).is_err(), "op 7 takes no payload");
    assert!(ProgInstruction::decode(&[127, 8]).is_err(), "unknown op");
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
    // The plain `--features devnet` build (no beta-gate): tag 127 (every op) / 128 answer 145 and
    // nothing is created; InitMarket needs no gate (every other suite relies on that).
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
    let admin = env.admin.insecure_clone();
    let rules = env.default_launch();
    assert_err(&env.set_launch_as(&admin, rules), E_GATE_INVALID, "tag 127 op 4 on a plain build");
    assert_err(&env.sync(&w, &[]), E_GATE_INVALID, "tag 127 op 5 on a plain build");
    let (m, c) = (Pubkey::new_unique(), Pubkey::new_unique());
    assert_err(&env.release(m, c), E_GATE_INVALID, "tag 127 op 6 on a plain build");
    let somebody = stranger(&mut env);
    env.init_market_as(&somebody, false).expect("plain build: InitMarket needs no gate");
}

#[test]
fn beta_cu_report() {
    // C19 (council prog832: CU claim unevidenced): the SAME flows on the gated and the plain
    // devnet build (`P1_WRAPPER_SO` / target/deploy/percolator_prog.so), printed side by side.
    let mut out = Vec::new();
    for plain in [false, true] {
        let mut env = if plain {
            let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            path.push("target/deploy/percolator_prog.so");
            let so = std::env::var_os("P1_WRAPPER_SO").map(PathBuf::from).unwrap_or(path);
            let mut env = Env::bare();
            env.svm.add_program(env.program_id, &std::fs::read(so).expect("plain BPF"));
            env.plain = true;
            env.init_market(false).unwrap();
            env.configure_auth_mark().unwrap();
            env.hand_oracle_to_keeper();
            env.set_risk_limits(1_000 * POS_SCALE, 1);
            env
        } else {
            Env::gated()
        };
        let lp = env.lp();
        let a = env.trader();
        env.push_auth_mark();
        let open = env.open(&a, &lp, 2 * Q).unwrap();
        let reduce = env.trade_bare(&a, &lp, -Q).unwrap();
        let dep = env.deposit(&a.kp, a.portfolio, 1).unwrap();
        let creator = stranger(&mut env);
        let init = env.init_market_as(&creator, !plain).unwrap();
        out.push((open, reduce, dep, init));
        println!(
            "CU {}: open TradeCpi {open}, reduce TradeCpi (no gate accounts) {reduce}, \
             Deposit (positioned top-up) {dep}, InitMarket {init}",
            if plain { "plain (devnet)" } else { "gated (devnet,beta-gate)" }
        );
    }
    let (g, p) = (out[0], out[1]);
    println!(
        "CU gate overhead: open +{}, reduce +{}, deposit +{}, InitMarket +{} (creates the creator record)",
        g.0 as i64 - p.0 as i64,
        g.1 as i64 - p.1 as i64,
        g.2 as i64 - p.2 as i64,
        g.3 as i64 - p.3 as i64
    );
    assert!(g.0 < 200_000 && g.1 < 200_000 && g.2 < 100_000 && g.3 < 200_000);
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Hybrid (Pyth) asset: the plain build leaves it unbound (after-hours trading); the beta
// bounds it by default (fix832 decision E11), tighten-only.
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
fn beta_gate_hybrid_opens_bounded_by_publish_age_on_the_gated_build() {
    let mut env = Env::bare();
    env.init_gate(DEFAULT_LIMITS).unwrap();
    env.set_launch(env.default_launch());
    env.init_market(true).unwrap();
    let feed = [7u8; 32];
    let mut clock = env.svm.get_sysvar::<Clock>();
    clock.unix_timestamp = 1_000;
    env.svm.set_sysvar::<Clock>(&clock);
    let now_ts = 1_000;
    let leg = pyth_account(&mut env, &feed, 1_000_000, now_ts); // $1.00 at expo -6
    let (now_slot, seq, market_id) = (env.slot(), env.seqs().oracle_observation + 1, env.market_id());
    let (admin, m) = (env.creator.insecure_clone(), env.market);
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
    // #831 round 4 (merged): every build bounds a Hybrid open by each leg's own publish age,
    // min(max_staleness_secs, 60 s). The beta adds nothing for Hybrid and loosens nothing.
    // 60 s (and 150 slots) after the publish with no newer read: still openable.
    let s = env.last_good_oracle_slot() + 150;
    env.warp_secs(s, 60);
    env.open(&a, &lp, Q).expect("Hybrid open at exactly 60 s of publish age");
    // 61 s: refused (140); a reduce clears.
    env.warp_secs(s + 1, 1);
    assert_err(&env.open(&a, &lp, Q), E_STALE_OPEN, "Hybrid open at 61 s of publish age");
    env.trade_bare(&a, &lp, -Q).expect("Hybrid reduce past the bound");
    assert_eq!(env.pos(a.portfolio), 2 * Q);
    // A gate value cannot loosen it.
    let mut l = env.current_limits();
    l.max_age = 10_000;
    env.set_limits(l);
    assert_err(&env.open(&a, &lp, Q), E_STALE_OPEN, "cannot be loosened");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Round 3 (council prog832r2 findings 1, 2, 4; orchestrator product calls 2026-12-08 ~12:09):
// live-market counting + refundable creation bond + per-creator live limit; fees only go down
// once a market has traded; the backing top-up (tag 24) is allowlisted and market-capped.
// Fail-first (round 3): RED on the 5bec5c89 gated image (logs in out/fix832-logs/r3-*).
// ─────────────────────────────────────────────────────────────────────────────────────────

/// Mint `n` throwaway wallets with `sol` SOL each.
fn wallets(env: &mut Env, n: usize, sol: u64) -> Vec<Keypair> {
    (0..n)
        .map(|_| {
            let k = Keypair::new();
            env.svm.airdrop(&k.pubkey(), sol * 1_000_000_000).unwrap();
            k
        })
        .collect()
}

fn gated_bare() -> Env {
    let mut env = Env::bare();
    env.init_gate(DEFAULT_LIMITS).unwrap();
    env.set_launch(env.default_launch());
    env
}

#[test]
fn beta_r3_creation_carries_a_bond_and_50_markets_cost_50_bonds() {
    let mut env = gated_bare();
    // A wallet that cannot pay the bond cannot create a market.
    let poor = Keypair::new();
    env.svm.airdrop(&poor.pubkey(), BOND / 2).unwrap();
    assert!(
        env.init_market_as(&poor, true).is_err(),
        "a wallet holding half a bond (0.5 SOL) created a market"
    );
    assert_eq!(env.gate().markets_live, 0);
    // 17 throwaway wallets (council attacker PoC) try to fill the 50-market deployment cap.
    let ws = wallets(&mut env, 17, 10);
    let mut created = 0u32;
    let mut paid_total = 0u64;
    let mut locked_total = 0u64;
    'fill: for w in &ws {
        for _ in 0..bg::BUILD_MAX_MARKETS_PER_CREATOR {
            if created == bg::BUILD_MAX_MARKETS_TOTAL {
                break 'fill;
            }
            let before = env.lamports(&w.pubkey());
            env.init_market_as(w, true)
                .unwrap_or_else(|e| panic!("market {created}: {e}"));
            let spent = before - env.lamports(&w.pubkey());
            assert!(
                spent >= BOND,
                "market {created}: the creator spent {spent} lamports, less than the {BOND} bond"
            );
            let m = env.market;
            let rec = env.market_record(&m).expect("a bonded market record");
            assert_eq!((rec.bond_lamports, rec.creator, rec.released), (BOND, w.pubkey().to_bytes(), false));
            assert_eq!(rec.market, m.to_bytes());
            paid_total += spent;
            locked_total += env.lamports(&market_pda(&m));
            created += 1;
        }
    }
    assert_eq!(created, bg::BUILD_MAX_MARKETS_TOTAL);
    assert_eq!(env.gate().markets_live, bg::BUILD_MAX_MARKETS_TOTAL);
    // 50 markets locked 50 bonds (plus each record's rent), all paid by their creators.
    assert!(locked_total >= 50 * BOND, "locked {locked_total} < 50 bonds");
    assert!(paid_total >= 50 * BOND, "paid {paid_total} < 50 bonds");
    println!("R3 50 markets: creators paid {paid_total} lamports, records hold {locked_total} (bond {BOND})");
    // The 51st is refused (148) until a market is released.
    let last = ws.last().unwrap().insecure_clone();
    assert_err(&env.init_market_as(&last, true), E_MARKET_LIMIT, "51st market");
}

#[test]
fn beta_r3_cap_frees_when_a_market_is_released() {
    let mut env = gated_bare();
    let erin = stranger(&mut env);
    let mut mine = Vec::new();
    for i in 0..bg::BUILD_MAX_MARKETS_PER_CREATOR {
        env.init_market_as(&erin, true)
            .unwrap_or_else(|e| panic!("market {i}: {e}"));
        mine.push(env.market);
    }
    assert_err(&env.init_market_as(&erin, true), E_MARKET_LIMIT, "4th LIVE market by one creator");
    // A LIVE market cannot be released (no slot is given back for a tradable market).
    assert_err(&env.release(mine[1], erin.pubkey()), E_NOT_TERMINAL, "live market");
    // The creator resolves market 0; then ANYONE releases it (sent by the fee payer alone).
    env.market = mine[0];
    env.resolve_market().expect("creator resolves");
    env.release(mine[0], erin.pubkey()).expect("permissionless release");
    assert_eq!(env.creator_markets(&erin.pubkey()), Some(2), "per-creator slot freed");
    assert_eq!(env.gate().markets_live, 2, "deployment slot freed");
    env.init_market_as(&erin, true).expect("erin may launch again");
    assert_eq!(env.creator_markets(&erin.pubkey()), Some(3));
    // Deployment cap: full at the live count, freed by a release.
    let mut r = env.default_launch();
    r.max_markets_total = env.gate().markets_live; // 3: full
    env.set_launch(r);
    let gina = stranger(&mut env);
    assert_err(&env.init_market_as(&gina, true), E_MARKET_LIMIT, "deployment full");
    env.market = mine[1];
    env.resolve_market().expect("resolve market 1");
    env.release(mine[1], erin.pubkey()).expect("release market 1");
    env.init_market_as(&gina, true).expect("a released slot is reusable by anyone");
    assert_eq!(env.gate().markets_live, 3);
}

#[test]
fn beta_r3_bond_refunded_on_clean_close_only_and_never_twice() {
    let mut env = gated_bare();
    let ivy = stranger(&mut env);
    let treasury = env.treasury;
    // CLEAN: resolved by its creator, nothing traded, no shortfall -> bond + rent to the creator.
    env.init_market_as(&ivy, true).unwrap();
    let m1 = env.market;
    let held = env.lamports(&market_pda(&m1));
    assert!(held >= BOND, "record holds the bond");
    env.resolve_market().unwrap();
    let (ivy0, t0) = (env.lamports(&ivy.pubkey()), env.lamports(&treasury));
    let cu = env.release(m1, ivy.pubkey()).expect("clean release");
    println!("R3 CU tag 127 op 6 RELEASE (clean, slot + bond in one call) = {cu}");
    assert_eq!(env.lamports(&ivy.pubkey()) - ivy0, held, "clean: bond + rent refunded exactly");
    assert_eq!(env.lamports(&treasury), t0, "clean: nothing forfeited");
    assert!(env.market_record(&m1).is_none(), "record emptied");
    // No double refund: the record is gone.
    let ivy1 = env.lamports(&ivy.pubkey());
    assert_err(&env.release(m1, ivy.pubkey()), E_GATE_INVALID, "second release");
    assert_eq!(env.lamports(&ivy.pubkey()), ivy1, "no second refund");

    // UNCLEAN (abandoned): the oracle died past the permissionless-resolve horizon and anyone
    // resolved it -> the bond goes to the treasury, only the record's rent back to the creator.
    env.init_market_as(&ivy, true).unwrap();
    let m2 = env.market;
    env.configure_auth_mark().expect("ivy configures her oracle");
    env.configure_stale_resolve(9_000, 5);
    let held2 = env.lamports(&market_pda(&m2));
    let s = env.last_good_oracle_slot() + 10_000;
    env.warp(s);
    env.resolve_stale().expect("permissionless stale resolve");
    // A stranger cannot redirect the refund or the forfeit.
    let thief = Keypair::new().pubkey();
    assert_err(&env.release(m2, thief), E_GATE_INVALID, "refund to a non-creator");
    assert_err(&env.release_to(m2, ivy.pubkey(), thief), E_GATE_INVALID, "forfeit to a non-treasury");
    let (ivy2, t2) = (env.lamports(&ivy.pubkey()), env.lamports(&treasury));
    env.release(m2, ivy.pubkey()).expect("unclean release");
    assert_eq!(env.lamports(&treasury) - t2, BOND, "unclean: bond forfeited to the treasury");
    assert_eq!(env.lamports(&ivy.pubkey()) - ivy2, held2 - BOND, "unclean: rent only");
    assert_err(&env.release(m2, ivy.pubkey()), E_GATE_INVALID, "no second settlement");
    assert_eq!(env.creator_markets(&ivy.pubkey()), Some(0));
}

#[test]
fn beta_r3_resolved_market_frees_its_slot_at_once_and_settles_the_bond_after_the_claims() {
    // Positions at resolution: phase A (slot) now, phase B (bond) once every position settled.
    let (mut env, lp, a, b) = world(GateState::Normal);
    let (m, c) = (env.market, env.creator.pubkey());
    assert_err(&env.release(m, c), E_NOT_TERMINAL, "live market with positions");
    // A second live market of the same creator, so a double decrement cannot hide behind the
    // saturating counts.
    let creator = env.creator.insecure_clone();
    let (vault, va) = (env.vault, env.vault_authority);
    env.init_market_as(&creator, true).expect("second market");
    (env.market, env.vault, env.vault_authority) = (m, vault, va);
    assert_eq!(env.creator_markets(&c), Some(2));
    assert_eq!(env.gate().markets_live, 2);
    env.resolve_market().unwrap();
    let held = env.lamports(&market_pda(&m));
    env.release(m, c).expect("slot released at resolution");
    assert_eq!(env.creator_markets(&c), Some(1), "slot freed while claims are pending");
    assert_eq!(env.gate().markets_live, 1);
    let rec = env.market_record(&m).expect("bond still held");
    assert!(rec.released);
    assert_eq!(env.lamports(&market_pda(&m)), held, "bond untouched");
    assert_err(&env.release(m, c), E_NOT_TERMINAL, "nothing to do until the positions settle");
    env.close_resolved(&a, true).expect("A claims");
    env.close_resolved(&b, true).expect("B claims");
    let s = env.slot() + 10;
    env.warp(s);
    let lp_as_trader = Trader { kp: lp.owner.insecure_clone(), portfolio: lp.account };
    env.close_resolved(&lp_as_trader, false).expect("LP force-closed by a stranger");
    let c0 = env.lamports(&c);
    env.release(m, c).expect("bond settles once every position is closed");
    assert_eq!(env.lamports(&c) - c0, held, "clean close at par: full refund");
    assert!(env.market_record(&m).is_none());
    assert_eq!(env.gate().markets_live, 1, "counted once");
    assert_eq!(env.creator_markets(&c), Some(1), "counted once");
}

#[test]
fn beta_r3_fees_only_go_down_once_a_market_has_traded() {
    let mut env = Env::gated();
    // Before the first trade any value within the cap is allowed, up or down.
    env.set_trade_fee(10).expect("raise before the first trade");
    env.set_trade_fee(5).expect("lower before the first trade");
    env.set_maintenance_fee(1).expect("maintenance raise before the first trade");
    env.set_maintenance_fee(0).expect("and back");
    let lp = env.lp();
    let a = env.trader();
    env.push_auth_mark();
    let s = env.suffix(&[a.kp.pubkey()], false);
    env.trade_cpi_fee(&a, &lp, 100 * Q, 5, s).expect("open signed at 5 bps");
    // With open interest: every raise refused (150), by the creator / marketauth.
    assert_err(&env.set_trade_fee(6), E_FEE_RAISE, "trade fee raise with OI");
    assert_err(&env.set_maintenance_fee(1), E_FEE_RAISE, "maintenance fee raise with OI");
    assert_eq!(env.trade_fee_base(), 5);
    // Lowering is allowed with OI.
    env.set_trade_fee(2).expect("lower with OI");
    // An exit signed at the OLD rate (5) still clears after the lowering, and one at the new.
    env.trade_cpi_fee(&a, &lp, -50 * Q, 5, vec![]).expect("reduce signed at the old 5 bps");
    env.trade_cpi_fee(&a, &lp, -50 * Q, 2, vec![]).expect("close signed at the new 2 bps");
    assert_eq!(env.pos(a.portfolio), 0, "flat");
    assert_err(&env.set_trade_fee(3), E_FEE_RAISE, "still refused: the LP holds the other side");
    env.set_trade_fee(0).expect("lower to zero");
}

#[test]
fn beta_r3_backing_top_up_is_allowlisted_and_market_capped() {
    // Council prog832r2 finding 4 (LP PoC): tag 24 bought a withdrawable claim with no
    // allowlist and no market cap.
    let mut env = Env::gated();
    let (admin, m) = (env.creator.insecure_clone(), env.market);
    let bkp = Keypair::new();
    env.svm.airdrop(&bkp.pubkey(), 10_000_000_000).unwrap();
    let b = bkp.pubkey();
    let (market_id, epoch) = (env.market_id(), env.seqs().authority_epoch);
    env.send(
        ProgInstruction::UpdateAssetAuthority {
            asset_index: 0,
            market_id,
            kind: 3,
            new_pubkey: b.to_bytes(),
            authority_epoch: epoch,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new_readonly(b, true),
            AccountMeta::new(m, false),
        ],
        &[&admin, &bkp],
    )
    .expect("creator names b the backing authority");
    let cap = DEFAULT_LIMITS.market_cap;
    let mut top_up = |env: &mut Env, amount: u128, intent: u64, suffix: Vec<AccountMeta>| {
        let src = env.new_token(&b, amount as u64);
        let (market_id, epoch) = (env.market_id(), env.seqs().authority_epoch);
        let ledger = state::derive_lp_backing_ledger(&env.program_id, &m, 1).0;
        let (vault, slot) = (env.vault, env.slot());
        let mut accounts = vec![
            AccountMeta::new(b, true),
            AccountMeta::new(m, false),
            AccountMeta::new(src, false),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(ledger, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
        ];
        accounts.extend(suffix);
        env.send(
            ProgInstruction::TopUpBackingBucket {
                domain: 1,
                market_id,
                intent_id: intent,
                authority_epoch: epoch,
                amount,
                expiry_slot: slot + 20,
            },
            accounts,
            &[&bkp],
        )
    };
    let s = env.suffix(&[b], false);
    assert_err(&top_up(&mut env, 50 * DEPOSIT, 1, s), E_NOT_ALLOWLISTED, "non-allowlisted backer");
    assert_err(&top_up(&mut env, DEPOSIT, 2, vec![]), E_GATE_INVALID, "no gate suffix");
    env.allow(&b, 1, 0);
    let s = env.suffix(&[b], false);
    assert_err(&top_up(&mut env, cap + 1, 3, s), E_MARKET_CAP, "over the market TVL cap");
    let s = env.suffix(&[b], false);
    top_up(&mut env, DEPOSIT, 4, s).expect("allowlisted, within the cap");
}

/// A single-leg Hybrid (Pyth) market on the gated build with an open 2-unit long for A.
fn hybrid_world() -> (Env, Lp, Trader) {
    let mut env = gated_bare();
    env.init_market(true).unwrap();
    let feed = [7u8; 32];
    let mut clock = env.svm.get_sysvar::<Clock>();
    clock.unix_timestamp = 1_000;
    env.svm.set_sysvar::<Clock>(&clock);
    let leg = pyth_account(&mut env, &feed, 1_000_000, 1_000);
    let (now_slot, seq, market_id) = (env.slot(), env.seqs().oracle_observation + 1, env.market_id());
    let (admin, m) = (env.creator.insecure_clone(), env.market);
    env.send(
        ProgInstruction::ConfigureHybridOracle {
            market_id,
            asset_index: 0,
            now_slot,
            now_unix_ts: 1_000,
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
    (env, lp, a)
}

#[test]
fn beta_r3_hybrid_stale_exits_are_never_double_refused_on_the_gated_build() {
    // Round 3 stacking check: #831 round 3 bounds Hybrid opens on a stale external oracle on
    // EVERY build (round 4: by each leg's publish age). Neither the build nor the gate may refuse
    // an exit: with the legs' publish 1,000 s old, a reduce, a close and a withdraw all clear,
    // with and without the gate suffix.
    let (mut env, lp, a) = hybrid_world();
    let s = env.last_good_oracle_slot() + 1_000;
    env.warp_secs(s, 1_000); // ~1,000 slots / s: the legs' publish is 1,000 s old
    assert_err(&env.open(&a, &lp, Q), E_STALE_OPEN, "stale Hybrid open refused");
    let with_gate = env.suffix(&[a.kp.pubkey()], false);
    env.trade_cpi_with(&a, &lp, -Q, with_gate).expect("stale reduce WITH the gate suffix");
    env.trade_bare(&a, &lp, -Q).expect("stale close with no gate account");
    assert_eq!(env.pos(a.portfolio), 0, "flat");
    env.withdraw(&a, DEPOSIT / 4, true).expect("stale withdraw with the gate suffix");
    env.withdraw(&a, DEPOSIT / 4, false).expect("stale withdraw with no gate account");
    // ...and in reduce-only with the trader delisted (every gate state at once).
    let (mut env, lp, a) = hybrid_world();
    let g = env.guardian.insecure_clone();
    env.reduce_only_on_as(&g).unwrap();
    env.allow(&a.kp.pubkey(), 0, 0);
    let s = env.last_good_oracle_slot() + 1_000;
    env.warp_secs(s, 1_000);
    env.trade_bare(&a, &lp, -2 * Q).expect("stale close, reduce-only, delisted");
    env.withdraw(&a, DEPOSIT / 2, false).expect("stale withdraw, reduce-only, delisted");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// fix832 ROUND 4 (council prog832r3): idle eviction (finding 1), CloseSlab never forfeits a
// clean bond (finding 2), refund / forfeit tests that can fail (finding 3: creator, gate admin
// and bond treasury are three different wallets in every fixture), gate fee ceiling, margin
// top-ups never refused (round 4 wording; superseded by the round 9 / 10 scope). Fail-first: RED on the bc8d363a gated image (`BETA_GATE_SO` +
// `BETA_FAIL_FIRST_OLD_SO`), logs in out/fix832-logs/r4-*.
// ─────────────────────────────────────────────────────────────────────────────────────────

fn record_rent(env: &Env, m: &Pubkey) -> u64 {
    env.lamports(&market_pda(m)) - BOND
}

#[test]
fn beta_r4_idle_empty_market_is_evicted_by_a_stranger_after_its_horizon_and_forfeits_its_bond() {
    let mut env = gated_bare();
    let sam = stranger(&mut env); // the squatter
    assert_ne!(sam.pubkey(), env.admin.pubkey());
    assert_ne!(env.treasury, env.admin.pubkey());
    let mut ms = Vec::new();
    let born = env.slot();
    for _ in 0..bg::BUILD_MAX_MARKETS_PER_CREATOR {
        env.init_market_as(&sam, true).expect("sam launches");
        ms.push(env.market);
    }
    assert_err(&env.init_market_as(&sam, true), E_MARKET_LIMIT, "sam is at his live limit");
    if !old_image() {
        // (The bc8d363a fail-first image has a version-1 record without these fields.)
        let rec = env.market_record(&ms[0]).expect("record");
        assert_eq!(rec.idle_evict_slots, bg::BUILD_IDLE_EVICT_SLOTS, "born with the build horizon");
        assert_eq!(rec.created_slot, born, "birth slot recorded");
    }
    // Before the horizon: refused (153), by anyone.
    env.warp(born + bg::BUILD_IDLE_EVICT_SLOTS - 1);
    assert_err(&env.evict(ms[0], sam.pubkey()), E_NOT_EVICTABLE, "one slot before the horizon");
    // At the horizon a STRANGER (the fee payer alone, no signer) evicts the empty market.
    env.warp(born + bg::BUILD_IDLE_EVICT_SLOTS);
    let thief = Pubkey::new_unique();
    assert_err(&env.evict_to(ms[0], sam.pubkey(), thief), E_GATE_INVALID, "forfeit to a non-treasury");
    assert_err(&env.evict_to(ms[0], thief, env.treasury), E_GATE_INVALID, "rent to a non-creator");
    let rent = record_rent(&env, &ms[0]);
    let (s0, t0, a0, live0) = (
        env.lamports(&sam.pubkey()),
        env.lamports(&env.treasury),
        env.lamports(&env.admin.pubkey()),
        env.gate().markets_live,
    );
    let cu = env.evict(ms[0], sam.pubkey()).expect("a stranger evicts the idle market");
    println!("R4 CU tag 127 op 7 EVICT = {cu}");
    assert_eq!(env.lamports(&env.treasury) - t0, BOND, "bond FORFEITED to the treasury");
    assert_eq!(env.lamports(&sam.pubkey()) - s0, rent, "the squatter gets only the record's rent");
    assert_eq!(env.lamports(&env.admin.pubkey()), a0, "the gate admin gets nothing");
    assert!(env.market_record(&ms[0]).is_none(), "record emptied");
    assert_eq!(env.gate().markets_live, live0 - 1, "deployment slot freed");
    assert_eq!(env.creator_markets(&sam.pubkey()), Some(2), "creator slot freed");
    assert_eq!(env.market_mode(&ms[0]), 1, "the evicted market is resolved: no trade, no deposit");
    // Once: a second eviction or a RELEASE finds no record.
    assert_err(&env.evict(ms[0], sam.pubkey()), E_GATE_INVALID, "second eviction");
    assert_err(&env.release(ms[0], sam.pubkey()), E_GATE_INVALID, "release after eviction");
    // The freed slot is usable again.
    env.init_market_as(&sam, true).expect("the freed slot is reusable");

    // A market with USER MONEY is never evictable: an allowlisted trader deposits into ms[1].
    env.select_market(ms[1]);
    env.configure_auth_mark().expect("sam configures ms[1]'s oracle");
    let t = env.trader();
    assert_err(&env.evict(ms[1], sam.pubkey()), E_NOT_EVICTABLE, "a funded market");
    // ...and once the money left (a flat withdraw) it is idle and empty again.
    env.withdraw(&t, DEPOSIT, false).expect("the trader withdraws everything");
    env.evict(ms[1], sam.pubkey()).expect("empty again: evictable");
    // A resolved market is not evictable (op 6 RELEASE is its path).
    env.select_market(ms[2]);
    env.resolve_market().expect("sam resolves ms[2]");
    assert_err(&env.evict(ms[2], sam.pubkey()), E_NOT_EVICTABLE, "resolved: RELEASE instead");
    env.release(ms[2], sam.pubkey()).expect("clean release");

    // The admin may SHORTEN the horizon (within the build floor) for markets born after it.
    let mut r = env.default_launch();
    r.idle_evict_slots = bg::BUILD_MIN_IDLE_EVICT_SLOTS;
    env.set_launch(r);
    env.init_market_as(&sam, true).unwrap();
    let short = env.market;
    let rec = env.market_record(&short).unwrap();
    assert_eq!(rec.idle_evict_slots, bg::BUILD_MIN_IDLE_EVICT_SLOTS);
    env.warp(rec.created_slot + bg::BUILD_MIN_IDLE_EVICT_SLOTS);
    env.evict(short, sam.pubkey()).expect("the shorter horizon applies to a market born under it");
    let mut r = env.default_launch();
    r.idle_evict_slots = bg::BUILD_MIN_IDLE_EVICT_SLOTS - 1;
    let admin = env.admin.insecure_clone();
    assert_err(&env.set_launch_as(&admin, r), E_GATE_INVALID, "below the build floor");
}

#[test]
fn beta_r4_market_with_positions_is_never_evictable() {
    // An Env::gated market with an LP and a trader holding a position, far past the horizon.
    let mut env = Env::gated();
    let lp = env.lp();
    let a = env.trader();
    env.push_auth_mark();
    env.open(&a, &lp, 2 * Q).expect("open");
    let (m, c) = (env.market, env.creator.pubkey());
    let born = env.market_record(&m).map_or(10_000, |r| r.created_slot);
    env.warp(born + 10 * bg::BUILD_IDLE_EVICT_SLOTS);
    assert_err(&env.evict(m, c), E_NOT_EVICTABLE, "positions + money");
    // The exits still work, and once everyone left the market is idle and empty.
    env.trade_bare(&a, &lp, -2 * Q).expect("close");
    assert_err(&env.evict(m, c), E_NOT_EVICTABLE, "flat but funded");
    assert_eq!(env.market_mode(&m), 0, "still live");
}

/// `world(Normal)` resolved by its (non-admin) creator, every position claimed / force-closed.
fn resolved_and_claimed() -> (Env, Lp, Trader, Trader) {
    let (mut env, lp, a, b) = world(GateState::Normal);
    env.resolve_market().expect("creator resolves");
    env.close_resolved(&a, true).expect("A claims");
    env.close_resolved(&b, true).expect("B claims");
    let s = env.slot() + 10;
    env.warp(s);
    let lp_as_trader = Trader { kp: lp.owner.insecure_clone(), portfolio: lp.account };
    env.close_resolved(&lp_as_trader, false).expect("LP force-closed by a stranger");
    (env, lp, a, b)
}

/// ...and every portfolio closed (the terminal-empty state CloseSlab needs).
fn resolved_and_torn_down() -> Env {
    let (mut env, lp, a, b) = resolved_and_claimed();
    for (k, p) in [(&a.kp, a.portfolio), (&b.kp, b.portfolio), (&lp.owner, lp.account)] {
        let k = k.insecure_clone();
        env.close_portfolio(&k, p).expect("ClosePortfolio after the claim");
    }
    env
}

#[test]
fn beta_r4_clean_close_via_closeslab_refunds_the_creator_on_a_traded_market() {
    let mut env = resolved_and_torn_down();
    let (m, c, t, admin) = (env.market, env.creator.pubkey(), env.treasury, env.admin.pubkey());
    assert!(c != admin && c != t && t != admin, "three different wallets");
    let held = env.lamports(&market_pda(&m));
    assert!(held >= BOND);
    // CloseSlab must carry the record (145 without it) and is refused while the bond is held.
    assert_err(&env.close_slab(false), E_GATE_INVALID, "CloseSlab without the market record");
    assert_err(&env.close_slab(true), E_BOND_UNSETTLED, "CloseSlab before the bond settles");
    assert!(env.market_record(&m).is_some(), "nothing forfeited by the refused close");
    // RELEASE (anyone) settles: clean -> bond + rent to the CREATOR, nothing to the treasury.
    let (c0, t0, a0) = (env.lamports(&c), env.lamports(&t), env.lamports(&admin));
    env.release(m, c).expect("clean release");
    assert_eq!(env.lamports(&c) - c0, held, "creator refunded bond + rent");
    assert_eq!(env.lamports(&t), t0, "treasury got nothing");
    assert_eq!(env.lamports(&admin), a0, "gate admin got nothing");
    // ...and the creator's CloseSlab now goes through.
    env.close_slab(true).expect("CloseSlab after the bond settled");
}

#[test]
fn beta_r4_release_then_closeslab_in_one_transaction_refunds_the_creator() {
    // The client flow: [op 6 RELEASE, CloseSlab] in ONE transaction on a never-traded market.
    let mut env = gated_bare();
    let ivy = stranger(&mut env);
    env.init_market_as(&ivy, true).unwrap();
    let m = env.market;
    let held = env.lamports(&market_pda(&m));
    env.resolve_market().unwrap();
    let release = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(gate_pda(), false),
            AccountMeta::new_readonly(m, false),
            AccountMeta::new(market_pda(&m), false),
            AccountMeta::new(creator_pda(&ivy.pubkey()), false),
            AccountMeta::new(ivy.pubkey(), false),
            AccountMeta::new(env.treasury, false),
        ],
        data: vec![127, bg::OP_RELEASE],
    };
    let dst = env.new_token(&ivy.pubkey(), 0);
    let close = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(ivy.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new(env.vault, false),
            AccountMeta::new_readonly(env.vault_authority, false),
            AccountMeta::new(dst, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(env.mint, false),
            AccountMeta::new(market_pda(&m), false),
        ],
        data: ProgInstruction::CloseSlab { authority_epoch: env.seqs().authority_epoch }.encode(),
    };
    let (i0, t0) = (env.lamports(&ivy.pubkey()), env.lamports(&env.treasury));
    env.svm.expire_blockhash();
    let tx = Transaction::new_signed_with_payer(
        &[
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            release,
            close,
        ],
        Some(&env.payer.pubkey()),
        &[&env.payer, &ivy],
        env.svm.latest_blockhash(),
    );
    env.svm.send_transaction(tx).expect("RELEASE + CloseSlab in one transaction");
    assert!(env.lamports(&ivy.pubkey()) - i0 >= held, "creator refunded (plus the slab's rent)");
    assert_eq!(env.lamports(&env.treasury), t0, "treasury got nothing");
}

#[test]
fn beta_r4_shortfall_market_forfeits_its_bond_to_the_treasury() {
    // Council prog832r3 finding 3 / mutant MX1: RELEASE reads the SHORTFALL leg of "clean" from
    // the resolved payout ledger (halted, or a rate below 1, once a claim captured the snapshot)
    // or, before that, from the junior pool against the winners' positive-PnL bound. A real
    // haircut needs a long engine history (tests/p3_resolved_lock.rs); like its
    // `vpg_p2_1_halted_payout_ledger_fails_the_exits_closed`, this test sets the ledger by STATE
    // SURGERY on a resolved, terminal-empty user market, so it pins exactly the wiring MX1 cut.
    // Creator, gate admin and treasury are three different wallets; a control case (rate 1,
    // not halted) refunds the creator in full.
    type Surgery = fn(&mut percolator::MarketGroupV16HeaderAccount);
    let cases: [(&str, Surgery, bool); 4] = [
        ("snapshot captured, ledger halted", |h| {
            h.payout_snapshot_captured = 1;
            let mut l = h.resolved_payout_ledger.try_to_runtime().unwrap();
            l.payout_halted = true;
            l.current_payout_rate_num = 1;
            l.current_payout_rate_den = 1;
            h.resolved_payout_ledger = percolator::ResolvedPayoutLedgerV16Account::from_runtime(&l);
        }, true),
        ("snapshot captured, payout rate 9/10", |h| {
            h.payout_snapshot_captured = 1;
            let mut l = h.resolved_payout_ledger.try_to_runtime().unwrap();
            l.current_payout_rate_num = 9;
            l.current_payout_rate_den = 10;
            h.resolved_payout_ledger = percolator::ResolvedPayoutLedgerV16Account::from_runtime(&l);
        }, true),
        ("no snapshot, junior pool below the winners' bound", |h| {
            h.pnl_pos_bound_tot = percolator::V16PodU128::new(1);
        }, true),
        ("control: snapshot captured, rate 1, not halted", |h| {
            h.payout_snapshot_captured = 1;
            let mut l = h.resolved_payout_ledger.try_to_runtime().unwrap();
            l.current_payout_rate_num = 1;
            l.current_payout_rate_den = 1;
            h.resolved_payout_ledger = percolator::ResolvedPayoutLedgerV16Account::from_runtime(&l);
        }, false),
    ];
    for (what, surgery, unclean) in cases {
        let mut env = gated_bare();
        let ivy = stranger(&mut env);
        env.init_market_as(&ivy, true).unwrap();
        let (m, c, t, admin) = (env.market, ivy.pubkey(), env.treasury, env.admin.pubkey());
        assert!(c != admin && c != t && t != admin, "three different wallets");
        env.resolve_market().unwrap();
        let mut acct = env.svm.get_account(&m).unwrap();
        {
            let (_, g) = state::market_view_mut(&mut acct.data).unwrap();
            surgery(g.header);
        }
        env.svm.set_account(m, acct).unwrap();
        let held = env.lamports(&market_pda(&m));
        let (c0, t0, a0) = (env.lamports(&c), env.lamports(&t), env.lamports(&admin));
        env.release(m, c).unwrap_or_else(|e| panic!("{what}: release: {e}"));
        if unclean {
            assert_eq!(env.lamports(&t) - t0, BOND, "{what}: bond forfeited to the treasury");
            assert_eq!(env.lamports(&c) - c0, held - BOND, "{what}: the creator gets the rent only");
        } else {
            assert_eq!(env.lamports(&t), t0, "{what}: nothing forfeited");
            assert_eq!(env.lamports(&c) - c0, held, "{what}: full refund");
        }
        assert_eq!(env.lamports(&admin), a0, "{what}: the gate admin gets nothing");
    }
}

#[test]
fn beta_r4_backing_fee_rises_are_refused_per_side_once_traded() {
    // Council prog832r3 mutant MX2: the backing-fee rule must read the SAME side's current fee.
    let mut env = Env::gated();
    let ins = stranger(&mut env);
    env.place_insurance_authority(&ins.pubkey());
    env.set_backing_fee(&ins, 0, 10).expect("long 10 bps before the first trade");
    env.set_backing_fee(&ins, 1, 50).expect("short 50 bps before the first trade");
    let lp = env.lp();
    let a = env.trader();
    env.push_auth_mark();
    let s = env.suffix(&[a.kp.pubkey()], false);
    env.trade_cpi_fee(&a, &lp, 10 * Q, 0, s).expect("open");
    // Long: 10 -> 30 is a RAISE (below the short side's 50: a wrong-side read would pass it).
    assert_err(&env.set_backing_fee(&ins, 0, 30), E_FEE_RAISE, "long backing fee raise");
    assert_err(&env.set_backing_fee(&ins, 1, 51), E_FEE_RAISE, "short backing fee raise");
    env.set_backing_fee(&ins, 1, 20).expect("short lowered with OI");
    // Short: 20 -> 40 is a raise (below nothing on the long side's 10: still refused).
    assert_err(&env.set_backing_fee(&ins, 1, 40), E_FEE_RAISE, "short raise after lowering");
    env.set_backing_fee(&ins, 0, 5).expect("long lowered with OI");
    env.trade_bare(&a, &lp, -10 * Q).expect("close never refused");
}

#[test]
fn beta_r4_gate_fee_ceiling_holds_on_every_form() {
    let mut env = gated_bare();
    let dora = stranger(&mut env);
    for form in ALL_FORMS {
        let over = MarketSpec {
            form,
            max_trading_fee_bps: bg::BUILD_MAX_TRADING_FEE_BPS + 1,
            ..SPEC
        };
        assert_err(&env.init_market_spec(&dora, over), E_LAUNCH_RULE, &format!("{form:?}: fee ceiling + 1"));
    }
    env.init_market_spec(&dora, SPEC).expect("at the ceiling exactly");
}

#[test]
fn beta_r4_stale_or_pending_leg_counts_as_a_position() {
    // Council prog832r3 mutant MX3: the "holds a position" predicate (fee rule, RELEASE phase B,
    // EVICT) must count a STALE account or a PENDING obligation on either side even with zero
    // OI and zero stored positions. Such legs only arise deep in ADL / reset histories, so each
    // counter is set by STATE SURGERY on asset 0 (like tests/p3_resolved_lock.rs does for the
    // payout ledger); everything else about the market is empty.
    type Leg = fn(&mut percolator::AssetStateV16Account, u64);
    let legs: [(&str, Leg); 4] = [
        ("stale long", |a, v| a.stale_account_count_long = percolator::V16PodU64::new(v)),
        ("stale short", |a, v| a.stale_account_count_short = percolator::V16PodU64::new(v)),
        ("pending long", |a, v| a.pending_obligation_count_long = percolator::V16PodU64::new(v)),
        ("pending short", |a, v| a.pending_obligation_count_short = percolator::V16PodU64::new(v)),
    ];
    for (what, set) in legs {
        let mut env = gated_bare();
        let ivy = stranger(&mut env);
        env.init_market_as(&ivy, true).unwrap();
        let (m, c) = (env.market, ivy.pubkey());
        let surgery = |env: &mut Env, v: u64| {
            let mut acct = env.svm.get_account(&m).unwrap();
            {
                let (_, g) = state::market_view_mut(&mut acct.data).unwrap();
                set(&mut g.markets[0].engine.asset, v);
            }
            env.svm.set_account(m, acct).unwrap();
        };
        surgery(&mut env, 1);
        // Fee rule: a raise is refused (150) on a market "with a position".
        assert_err(&env.set_trade_fee(10), E_FEE_RAISE, &format!("{what}: trade fee raise"));
        // EVICT: never, whatever its age.
        let s = env.slot() + 2 * bg::BUILD_IDLE_EVICT_SLOTS;
        env.warp(s);
        assert_err(&env.evict(m, c), E_NOT_EVICTABLE, &format!("{what}: evict"));
        // RELEASE after resolution: the slot frees, the bond waits for the leg to settle.
        surgery(&mut env, 0);
        env.resolve_market().unwrap_or_else(|e| panic!("{what}: resolve: {e}"));
        surgery(&mut env, 1);
        env.release(m, c).unwrap_or_else(|e| panic!("{what}: phase A: {e}"));
        let rec = env.market_record(&m).unwrap_or_else(|| panic!("{what}: bond held"));
        assert!(rec.released, "{what}: slot freed");
        assert_err(&env.release(m, c), E_NOT_TERMINAL, &format!("{what}: bond waits for the leg"));
        surgery(&mut env, 0);
        let c0 = env.lamports(&c);
        env.release(m, c).unwrap_or_else(|e| panic!("{what}: phase B: {e}"));
        assert!(env.lamports(&c) - c0 >= BOND, "{what}: clean refund once settled");
    }
}


// ─────────────────────────────────────────────────────────────────────────────────────────
// Round 5 (council 2026-12-10-rc-prog832-fresh; lead calls RC5 1-4 and 7).
// ─────────────────────────────────────────────────────────────────────────────────────────

/// The current market's (vault token balance, accounted insurance).
fn vault_and_insurance(env: &Env, m: &Pubkey) -> (u64, u128) {
    let mut d = env.svm.get_account(m).unwrap().data;
    let (_, g) = state::market_view_mut(&mut d).unwrap();
    let ins = g.header.insurance.get();
    (env.token(&env.vault.clone()), ins)
}

/// RC5-1, council Risk PoC `risk_poc_one_atom_insurance_makes_a_squat_unevictable` turned
/// around: the creator seeds 1 atom of insurance (tag 9, ungated: a donation) and a stranger
/// STILL evicts the idle market after its horizon; the bond goes to the treasury and the
/// insurance stays in the (now resolved) market. Red on 934ce0e2 (153 forever).
#[test]
fn beta_r5_creator_seeded_insurance_does_not_block_evict() {
    let mut env = gated_bare();
    let sam = stranger(&mut env);
    env.init_market_as(&sam, true).expect("sam launches");
    let m = env.market;
    env.select_market(m);
    let born = env.market_record(&m).unwrap().created_slot;
    let src = env.new_token(&sam.pubkey(), 1);
    let (mid, ae, v) = (env.market_id(), env.seqs().authority_epoch, env.vault);
    env.send(
        ProgInstruction::TopUpInsurance { market_id: mid, intent_id: 1, authority_epoch: ae, amount: 1 },
        vec![
            AccountMeta::new(sam.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new(src, false),
            AccountMeta::new(v, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ],
        &[&sam],
    )
    .expect("creator seeds 1 atom of insurance (tag 9 is never gated)");
    let (vault0, ins0) = vault_and_insurance(&env, &m);
    assert_eq!((vault0, ins0), (1, 1), "the donation is the market's insurance");
    env.warp(born + bg::BUILD_IDLE_EVICT_SLOTS - 1);
    assert_err(&env.evict(m, sam.pubkey()), E_NOT_EVICTABLE, "one slot before the horizon");
    env.warp(born + bg::BUILD_IDLE_EVICT_SLOTS);
    let (s0, t0, live0) = (env.lamports(&sam.pubkey()), env.lamports(&env.treasury), env.gate().markets_live);
    let rent = record_rent(&env, &m);
    env.evict(m, sam.pubkey()).expect("RC5-1: a 1-atom insurance donation does not hold the slot");
    assert_eq!(env.lamports(&env.treasury) - t0, BOND, "bond FORFEITED to the treasury");
    assert_eq!(env.lamports(&sam.pubkey()) - s0, rent, "the squatter gets only the record's rent");
    assert_eq!(env.gate().markets_live, live0 - 1, "deployment slot freed");
    assert_eq!(env.market_mode(&m), 1, "resolved");
    assert_eq!(vault_and_insurance(&env, &m), (vault0, ins0), "no money moved: insurance stays");
}

/// RC5-1, council Attacker PoC `attacker_poc_squatter_blocks_eviction_with_one_atom_of_domain_
/// insurance` turned around: a NON-allowlisted creator activates asset 1 of a 2-slot market,
/// names itself insurance authority and budgets 1 atom to domain 2 (tag 56). A stranger still
/// evicts the market after its horizon. Red on 934ce0e2 (153 at 10x the horizon).
#[test]
fn beta_r5_domain_insurance_top_up_does_not_block_evict() {
    use percolator_prog::processor::ASSET_ACTION_ACTIVATE;
    let mut env = gated_bare();
    let sam = stranger(&mut env);
    assert!(env.entry(&sam.pubkey()).is_none(), "sam has no allowlist entry");
    NEXT_CAPACITY.with(|c| c.set(2));
    let born = env.slot();
    let r = env.init_market_as(&sam, true);
    NEXT_CAPACITY.with(|c| c.set(1));
    r.expect("sam launches a 2-slot market");
    let m = env.market;
    let (_cur, next) = state::read_asset_lifecycle_generation_preflight(
        &env.svm.get_account(&m).unwrap().data,
        1,
        true,
    )
    .unwrap();
    let now_slot = env.slot() + 1;
    env.warp(now_slot);
    let ep0 = env.seqs().authority_epoch;
    let a = sam.pubkey().to_bytes();
    env.send(
        ProgInstruction::UpdateAssetLifecycle {
            action: ASSET_ACTION_ACTIVATE,
            asset_index: 1,
            market_id: next,
            authority_epoch: ep0,
            now_slot,
            initial_price: PRICE,
            max_init_fee: u128::MAX,
            insurance_authority: a,
            insurance_operator: a,
            backing_bucket_authority: a,
            oracle_authority: a,
        },
        vec![AccountMeta::new(sam.pubkey(), true), AccountMeta::new(m, false)],
        &[&sam],
    )
    .expect("sam activates asset 1 (tag 40, exempt by classification)");
    let src = env.new_token(&sam.pubkey(), 1);
    let (mid1, ep1) = {
        let d = env.svm.get_account(&m).unwrap().data;
        (
            state::read_market_trade_preflight(&d, 1).unwrap().3,
            state::read_asset_control_sequences(&d, 1).unwrap().authority_epoch,
        )
    };
    let vault = env.vault;
    env.send(
        ProgInstruction::TopUpInsuranceDomain { domain: 2, market_id: mid1, intent_id: 1, authority_epoch: ep1, amount: 1 },
        vec![
            AccountMeta::new(sam.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new(src, false),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ],
        &[&sam],
    )
    .expect("tag 56: 1 atom budgeted to domain 2 (a donation)");
    let (vault0, ins0) = vault_and_insurance(&env, &m);
    assert_eq!((vault0, ins0), (1, 1));
    env.warp(born + bg::BUILD_IDLE_EVICT_SLOTS);
    let t0 = env.lamports(&env.treasury);
    env.evict(m, sam.pubkey()).expect("RC5-1: a 1-atom domain budget does not hold the slot");
    assert_eq!(env.lamports(&env.treasury) - t0, BOND, "bond FORFEITED to the treasury");
    assert_eq!(env.market_mode(&m), 1, "resolved");
    assert_eq!(vault_and_insurance(&env, &m), (vault0, ins0), "the budget stays in the market");
}

/// A positioned, WELL-margined trader (DEPOSIT of capital for 5 units at 1.0, IM 10%).
fn well_margined() -> (Env, Lp, Trader) {
    let mut env = Env::gated();
    let lp = env.lp();
    let a = env.trader();
    env.push_auth_mark();
    env.open(&a, &lp, 5 * Q).expect("A long 5");
    (env, lp, a)
}

/// RC5-2 (council finding 2): a positioned portfolio's top-up BEYOND its initial-margin
/// shortfall is new money, judged like any deposit: allowlist (141), wallet cap (142), market
/// cap (143), the gate suffix (145). One dust position no longer opens unlimited deposits.
/// Red on 934ce0e2 (every positioned top-up was exempt).
#[test]
fn beta_r5_positioned_top_up_beyond_im_is_capped_like_any_deposit() {
    // Wallet cap full: the old round-4 "never refused at a full wallet cap" no longer holds for
    // a well-margined account (its IM shortfall is 0, so the whole top-up is new money).
    let (mut env, _lp, a) = well_margined();
    env.allow(&a.kp.pubkey(), 1, DEPOSIT);
    assert_err(&env.deposit(&a.kp, a.portfolio, 1), E_WALLET_CAP, "positioned, above IM, cap full");
    assert_err(&env.deposit_with(&a.kp, a.portfolio, 7, vec![]), E_GATE_INVALID, "no suffix, above IM");
    // Delisted: refused (141).
    env.allow(&a.kp.pubkey(), 0, 0);
    assert_err(&env.deposit(&a.kp, a.portfolio, 1), E_NOT_ALLOWLISTED, "delisted, above IM");
    // Market cap full: refused (143), even with wallet room.
    env.allow(&a.kp.pubkey(), 1, 100 * DEPOSIT);
    let mut l = env.current_limits();
    l.market_cap = env.token(&env.vault.clone()) as u128;
    env.set_limits(l);
    assert_err(&env.deposit(&a.kp, a.portfolio, 1), E_MARKET_CAP, "positioned, above IM, market full");
    // With room it is an ordinary deposit, counted.
    l.market_cap += 10;
    env.set_limits(l);
    let before = env.entry(&a.kp.pubkey()).unwrap().deposited_atoms;
    env.deposit(&a.kp, a.portfolio, 10).expect("within both caps");
    assert_eq!(env.entry(&a.kp.pubkey()).unwrap().deposited_atoms, before + 10, "counted");
}

/// The gate's IM shortfall of `portfolio` on the current market, recomputed from chain state
/// with the same pure kernels the program uses (round 7: the staged EWMA mark in the span and
/// the pending fee / funding / rent; computed also for a flat portfolio, as a cure does).
fn im_shortfall_of(env: &Env, portfolio: &Pubkey) -> u128 {
    let mut md = env.svm.get_account(&env.market).unwrap().data;
    let (wcfg, _, _, _) = state::read_market_config_mode_and_capacity(&md).unwrap();
    let profiles: Vec<Option<state::AssetOracleProfileV16>> =
        (0..4).map(|i| state::read_asset_oracle_profile(&md, i).ok()).collect();
    let prev_rate = profiles[0].map_or(0, |p| p.maintenance_fee_previous_rate);
    let (_, g) = state::market_view_mut(&mut md).unwrap();
    let cfg = g.header.config.try_to_runtime_shape().unwrap();
    let now = core::cmp::max(env.svm.get_sysvar::<Clock>().slot, g.header.current_slot.get());
    let p = state::read_portfolio(&env.svm.get_account(portfolio).unwrap().data).unwrap();
    let legs: Vec<bg::TopUpLeg> = p
        .legs
        .iter()
        .filter(|l| l.active)
        .map(|l| {
            let a = &g.markets[l.asset_index as usize].engine.asset;
            let prof = profiles[l.asset_index as usize];
            let staged = prof.map_or(false, |p| {
                percolator_prog::oracle_v16::profile_is_ewma_mark(&p)
                    || percolator_prog::oracle_v16::profile_is_auth_mark(&p)
                    || percolator_prog::oracle_v16::profile_is_hybrid(&p)
            });
            bg::TopUpLeg {
                abs_q: l.basis_pos_q.unsigned_abs(),
                effective_price: a.effective_price.get(),
                target_price: a.raw_oracle_target_price.get(),
                pushed_price: prof.map_or(0, |p| p.oracle_target_price_e6),
                mark_price: if staged { prof.unwrap().mark_ewma_e6 } else { 0 },
                accrual_slots: now.saturating_sub(a.slot_last.get()).min(cfg.max_accrual_dt_slots),
            }
        })
        .collect();
    let req = bg::im_requirement_hi(&legs, cfg.initial_margin_bps, cfg.min_nonzero_im_req).saturating_add(
        bg::pending_charges_hi(
            &legs,
            cfg.max_abs_funding_e9_per_slot as u128 + cfg.rent_max_e9_per_slot as u128,
            core::cmp::max(wcfg.maintenance_fee_per_slot, prev_rate),
            now.saturating_sub(p.last_fee_slot),
        ),
    );
    bg::im_shortfall(req, p.capital, p.pnl, p.fee_credits)
}

/// RC5-2: a top-up that only brings a positioned account up to its initial margin is NEVER
/// refused — wallet cap full, market cap full, delisted, reduce-only, no gate suffix — and is
/// counted in the wallet's entry when the suffix is present; one atom beyond the shortfall is
/// judged like any deposit.
#[test]
fn beta_r5_margin_rescue_within_im_is_never_refused() {
    let mut env = Env::gated();
    let lp = env.lp();
    let a = env.trader_without_deposit();
    env.deposit(&a.kp, a.portfolio, 6_000_000).expect("A funds 6.0");
    env.push_auth_mark();
    env.open(&a, &lp, 50 * Q).expect("A long 50 at 1.0 (IM 5.0)");
    assert_eq!(im_shortfall_of(&env, &a.portfolio), 0, "A is above IM");
    // The mark doubles: A's IM requirement (and the gate's upper bound on it) passes its capital.
    env.push_auth_mark_at(2 * PRICE).expect("keeper pushes 2.0");
    let short = im_shortfall_of(&env, &a.portfolio);
    println!("R5 IM shortfall after the push = {short}");
    assert!(short > 1_000, "A is below IM: {short}");
    // Every cap shut and A delisted, reduce-only on.
    let vault_now = env.token(&env.vault.clone()) as u128;
    let mut l = env.current_limits();
    l.market_cap = vault_now;
    env.set_limits(l);
    env.allow(&a.kp.pubkey(), 0, 6_000_000);
    let g = env.guardian.insecure_clone();
    env.reduce_only_on_as(&g).unwrap();
    // One atom past the shortfall: new money, refused (delisted).
    assert_err(&env.deposit(&a.kp, a.portfolio, short + 1), E_NOT_ALLOWLISTED, "beyond the shortfall");
    assert_err(&env.deposit_with(&a.kp, a.portfolio, short + 1, vec![]), E_GATE_INVALID, "beyond, no suffix");
    // A rescue without the gate suffix: admitted (uncounted: no entry passed).
    let before = env.entry(&a.kp.pubkey()).unwrap().deposited_atoms;
    env.deposit_with(&a.kp, a.portfolio, 1_000, vec![]).expect("rescue without the suffix");
    assert_eq!(env.entry(&a.kp.pubkey()).unwrap().deposited_atoms, before);
    // The rest of the shortfall with the suffix: admitted AND counted.
    let rest = im_shortfall_of(&env, &a.portfolio);
    assert_eq!(rest, short - 1_000, "the rescue lowered the shortfall 1:1");
    let cu = env.deposit(&a.kp, a.portfolio, rest).expect("rescue up to IM exactly, every gate shut");
    println!("R5 CU gated margin rescue = {cu}");
    assert_eq!(env.entry(&a.kp.pubkey()).unwrap().deposited_atoms, before + rest, "counted");
    // At IM now: any further atom is new money.
    assert_eq!(im_shortfall_of(&env, &a.portfolio), 0);
    assert_err(&env.deposit(&a.kp, a.portfolio, 1), E_NOT_ALLOWLISTED, "at IM: new money");
    env.allow(&a.kp.pubkey(), 1, 1_000 * DEPOSIT);
    assert_err(&env.deposit(&a.kp, a.portfolio, 1), E_MARKET_CAP, "at IM, market full");
}

/// Round 6 (council rc-prog832-r2 finding 1, RC11-1): a keeper push BELOW the engine target
/// is adverse for a long. The next crank realises the loss and prices the IM there, so the
/// rescue the engine then needs (at the last-seen price) is never refused — delisted, every cap shut, reduce-only.
/// Long 50 at 1.0 with 6.0; push 0.5: loss 25.0 + IM 2.5 = 27.5 of equity, a 21.5 top-up.
/// Red on 5ec5a401 (the bound took max(target, push) and saw no shortfall: 141).
#[test]
fn beta_r6_rescue_after_a_down_push_is_never_refused() {
    let mut env = Env::gated();
    let lp = env.lp();
    let a = env.trader_without_deposit();
    env.deposit(&a.kp, a.portfolio, 6_000_000).expect("A funds 6.0");
    env.push_auth_mark();
    env.open(&a, &lp, 50 * Q).expect("A long 50 at 1.0 (IM 5.0)");
    assert_eq!(im_shortfall_of(&env, &a.portfolio), 0, "A is above IM");
    env.push_auth_mark_at(PRICE / 2).expect("keeper pushes 0.5");
    let short = im_shortfall_of(&env, &a.portfolio);
    println!("R6 IM shortfall after a down push = {short}");
    assert!(short >= 21_500_000, "the bound covers the post-crank need: {short}");
    let vault_now = env.token(&env.vault.clone()) as u128;
    let mut l = env.current_limits();
    l.market_cap = vault_now;
    env.set_limits(l);
    env.allow(&a.kp.pubkey(), 0, 6_000_000);
    let g = env.guardian.insecure_clone();
    env.reduce_only_on_as(&g).unwrap();
    assert_err(&env.deposit(&a.kp, a.portfolio, short + 1), E_NOT_ALLOWLISTED, "beyond the shortfall");
    let cu = env
        .deposit(&a.kp, a.portfolio, 21_500_000)
        .expect("the post-crank rescue, every gate shut");
    println!("R6 CU rescue after a down push = {cu}");
}

/// Seeds a cancellable close on `portfolio` (asset 0, long domain, `residual` atoms of loss) and
/// its market barrier — the state the engine's close machinery leaves before any progress (the
/// same seed as `v16_wrapper_cure_and_cancel_close_uses_owner_deposit_before_support_is_consumed`).
fn seed_cancellable_close(env: &mut Env, portfolio: &Pubkey, residual: u128) {
    seed_cancellable_close_on(env, portfolio, residual, SideV16::Long)
}

/// `seed_cancellable_close` on the `domain_side` domain of asset 0 (an open leg on asset 0 must be
/// on the OTHER side, as the engine's ledger check requires).
fn seed_cancellable_close_on(env: &mut Env, portfolio: &Pubkey, residual: u128, domain_side: SideV16) {
    let m = env.market;
    let mut ma = env.svm.get_account(&m).unwrap();
    let mut pa = env.svm.get_account(portfolio).unwrap();
    let (cfg, mut group) = state::read_market(&ma.data).unwrap();
    let mut acct = state::read_portfolio(&pa.data).unwrap();
    acct.close_progress = percolator::CloseProgressLedgerV16 {
        active: true,
        finalized: false,
        canceled: false,
        close_id: 1,
        asset_index: 0,
        market_id: group.assets[0].market_id,
        domain_side,
        gross_loss_at_close_start: residual,
        drift_reference_slot: 0,
        max_close_slot: u64::MAX,
        residual_remaining: residual,
        ..percolator::CloseProgressLedgerV16::EMPTY
    };
    group.pending_domain_loss_barriers[if domain_side == SideV16::Long { 0 } else { 1 }] = 1;
    state::write_market(&mut ma.data, &cfg, &group).unwrap();
    state::write_portfolio(&mut pa.data, &acct).unwrap();
    env.svm.set_account(m, ma).unwrap();
    env.svm.set_account(*portfolio, pa).unwrap();
}

fn cure_with(env: &mut Env, t: &Trader, amount: u128, suffix: Vec<AccountMeta>) -> Result<u64, String> {
    let source = env.new_token(&t.kp.pubkey(), amount as u64);
    let (portfolio_id, _, position_epoch) = env.identity(t.portfolio);
    let mut accounts = vec![
        AccountMeta::new(t.kp.pubkey(), true),
        AccountMeta::new(env.market, false),
        AccountMeta::new(t.portfolio, false),
        AccountMeta::new(source, false),
        AccountMeta::new(env.vault, false),
        AccountMeta::new_readonly(spl_token::ID, false),
    ];
    accounts.extend(suffix);
    let kp = t.kp.insecure_clone();
    env.send(
        ProgInstruction::CureAndCancelClose { portfolio_id, position_epoch, optional_deposit: amount },
        accounts,
        &[&kp],
    )
}

fn cure(env: &mut Env, t: &Trader, amount: u128) -> Result<u64, String> {
    let s = env.suffix(&[t.kp.pubkey()], true);
    cure_with(env, t, amount, s)
}

fn close_canceled(env: &Env, portfolio: &Pubkey) -> bool {
    state::read_portfolio(&env.svm.get_account(portfolio).unwrap().data).unwrap().close_progress.canceled
}

/// Round 6 (council rc-prog832-r2 finding 2, RC11-2): CureAndCancelClose's optional deposit
/// is a never-refused rescue only up to the IM shortfall (the close residual is inside it; the
/// round-6 text said "residual plus shortfall", superseded in round 7); a larger deposit is
/// judged whole as new money, like any Deposit (141 / 142 / 143 / 145). Red on 5ec5a401 (Exempt: a cure
/// of cap + 1 beyond the residual passed).
#[test]
fn beta_r6_cure_deposit_beyond_residual_is_capped_like_any_deposit() {
    const R: u128 = 1_000;
    let mut env = Env::gated();
    let a = env.trader_without_deposit();
    env.allow(&a.kp.pubkey(), 1, 1); // one atom of wallet room
    // Round 7 (RC13): a real bankrupt close: capital 0, pnl = -R, a close for R. Flat, so the
    // engine's cure needs exactly R (IM 0, no fee).
    seed_loss(&mut env, &a.portfolio, 0, -(R as i128), 0);
    seed_cancellable_close(&mut env, &a.portfolio, R);
    assert_eq!(im_shortfall_of(&env, &a.portfolio), R, "flat, no fee: exempt = R");
    assert_err(&cure(&mut env, &a, R + 2), E_WALLET_CAP, "two atoms beyond the residual, one of room");
    assert_err(&cure_with(&mut env, &a, R + 1, vec![]), E_GATE_INVALID, "beyond, no suffix");
    env.allow(&a.kp.pubkey(), 0, DEPOSIT);
    assert_err(&cure(&mut env, &a, R + 1), E_NOT_ALLOWLISTED, "beyond, delisted");
    env.allow(&a.kp.pubkey(), 1, 2 * DEPOSIT);
    let mut l = env.current_limits();
    l.market_cap = env.token(&env.vault.clone()) as u128;
    env.set_limits(l);
    assert_err(&cure(&mut env, &a, R + 1), E_MARKET_CAP, "beyond, market full");
    assert!(!close_canceled(&env, &a.portfolio), "nothing landed");
    // The residual itself: delisted, wallet cap full, market cap full, no suffix: admitted.
    env.allow(&a.kp.pubkey(), 0, 1);
    let g = env.guardian.insecure_clone();
    env.reduce_only_on_as(&g).unwrap();
    cure_with(&mut env, &a, R, vec![]).expect("cure of the residual, every gate shut, no suffix");
    assert!(close_canceled(&env, &a.portfolio));
    // The same with the suffix (the SDK's normal form), after the same loss again.
    seed_loss(&mut env, &a.portfolio, 0, -(R as i128), 0);
    seed_cancellable_close(&mut env, &a.portfolio, R);
    cure(&mut env, &a, R).expect("cure of the residual, every gate shut, with the suffix");
    assert!(close_canceled(&env, &a.portfolio));
    // With room, a cure beyond the residual is an ordinary counted deposit.
    seed_loss(&mut env, &a.portfolio, 0, -(R as i128), 0);
    seed_cancellable_close(&mut env, &a.portfolio, R);
    env.allow(&a.kp.pubkey(), 1, 2 * DEPOSIT);
    l.market_cap += 10 * R;
    env.set_limits(l);
    let cu = cure(&mut env, &a, R + 5).expect("within both caps");
    println!("R6 CU gated cure = {cu}");
    // The slot was synced down to the portfolio's capital (0) first, then the whole cure counted.
    assert_eq!(env.entry(&a.kp.pubkey()).unwrap().deposited_atoms, R + 5, "counted");
}

/// The state a bankrupt close leaves on `portfolio`: `capital` (the loss already took the rest),
/// `pnl` and `fee_credits`. The market's `c_tot` and negative-pnl count follow, so the market
/// stays consistent (the vault keeps the tokens: a surplus, as after a socialised loss).
fn seed_loss(env: &mut Env, portfolio: &Pubkey, capital: u128, pnl: i128, fee_credits: i128) {
    let m = env.market;
    let mut ma = env.svm.get_account(&m).unwrap();
    let mut pa = env.svm.get_account(portfolio).unwrap();
    let (cfg, mut group) = state::read_market(&ma.data).unwrap();
    let mut acct = state::read_portfolio(&pa.data).unwrap();
    group.c_tot = group.c_tot - acct.capital + capital;
    if acct.pnl >= 0 && pnl < 0 {
        group.negative_pnl_account_count += 1;
    } else if acct.pnl < 0 && pnl >= 0 {
        group.negative_pnl_account_count -= 1;
    }
    acct.capital = capital;
    acct.pnl = pnl;
    acct.fee_credits = fee_credits;
    state::write_market(&mut ma.data, &cfg, &group).unwrap();
    state::write_portfolio(&mut pa.data, &acct).unwrap();
    env.svm.set_account(m, ma).unwrap();
    env.svm.set_account(*portfolio, pa).unwrap();
}

/// Delisted, wallet / market cap full, reduce-only on: every gate shut.
fn shut_every_gate(env: &mut Env, t: &Trader) {
    let vault_now = env.token(&env.vault.clone()) as u128;
    let mut l = env.current_limits();
    l.market_cap = vault_now;
    env.set_limits(l);
    env.allow(&t.kp.pubkey(), 0, 1);
    let g = env.guardian.insecure_clone();
    env.reduce_only_on_as(&g).unwrap();
}

/// Round 7 (council rc-prog832-r3 LOW 1, lead call RC13): on a POSITIONED account the cure's
/// exempt part is the IM shortfall only; the close residual is not added on top (the shortfall
/// already counts |pnl| >= residual). Long 50 at 1.0, then capital 0 and pnl = -R (R = 3.0)
/// with a close for R: the engine needs R + IM = 8.0 (+ bound extras), not 2R + IM. One atom past it is new money (141 when
/// delisted); exactly it is admitted with every gate shut and cures the close.
/// Red on bb66f112 (exempt = R + shortfall: the shortfall + 1 cure passed the gate).
#[test]
fn beta_r7_cure_on_an_open_leg_is_exempt_only_to_the_im_shortfall() {
    const R: u128 = 3_000_000;
    let mut env = Env::gated();
    let lp = env.lp();
    let a = env.trader_without_deposit();
    env.deposit(&a.kp, a.portfolio, 6_000_000).expect("A funds 6.0");
    env.push_auth_mark();
    env.open(&a, &lp, 50 * Q).expect("A long 50 at 1.0 (IM 5.0)");
    // The bankrupt close of another leg took the capital: capital 0, pnl = -R, a close for R
    // on the short domain (the open long stays).
    seed_loss(&mut env, &a.portfolio, 0, -(R as i128), 0);
    seed_cancellable_close_on(&mut env, &a.portfolio, R, SideV16::Short);
    let short = im_shortfall_of(&env, &a.portfolio);
    println!("R7 open-leg cure shortfall = {short} (residual {R})");
    assert!(short >= 8_000_000 && short < 8_000_000 + R, "IM 5.0 + loss 3.0 (+ extras), not + R again: {short}");
    shut_every_gate(&mut env, &a);
    assert_err(&cure(&mut env, &a, short + 1), E_NOT_ALLOWLISTED, "one atom past the shortfall");
    assert_err(&cure(&mut env, &a, short + R), E_NOT_ALLOWLISTED, "the old residual + shortfall");
    assert!(!close_canceled(&env, &a.portfolio), "nothing landed");
    let cu = cure(&mut env, &a, short).expect("the cure the engine needs, every gate shut");
    println!("R7 CU open-leg cure = {cu}");
    assert!(close_canceled(&env, &a.portfolio), "cured");
}

/// Round 7 (council rc-prog832-r3 LOW 1 reverse edge, RC13): a FLAT bankrupt account with fee
/// debt F needs R + F to cure; all of it is exempt (the shortfall is computed also when flat).
/// Red on bb66f112 (flat: exempt = R only, the F part refused 141 at a delisted wallet).
#[test]
fn beta_r7_flat_cure_with_fee_debt_is_never_refused() {
    const R: u128 = 1_000;
    const F: u128 = 300;
    let mut env = Env::gated();
    let a = env.trader_without_deposit();
    seed_loss(&mut env, &a.portfolio, 0, -(R as i128), -(F as i128));
    seed_cancellable_close(&mut env, &a.portfolio, R);
    let need = im_shortfall_of(&env, &a.portfolio);
    println!("R7 flat fee-debt cure shortfall = {need}");
    assert!(need >= R + F, "loss + fee debt: {need}");
    shut_every_gate(&mut env, &a);
    assert_err(&cure(&mut env, &a, need + 1), E_NOT_ALLOWLISTED, "one atom past it");
    cure_with(&mut env, &a, need, vec![]).expect("R + F, every gate shut, no suffix");
    assert!(close_canceled(&env, &a.portfolio), "cured");
}

/// Round 7 (council rc-prog832-r3 note 3, RC13): the rescue bound carries the maintenance fee
/// pending since the account's last fee slot (and one accrual segment of funding + rent on its
/// legs). Fee 10/slot, 1,000 slots unbilled: a flat bankrupt account's cure of R + 10,000 is
/// never refused with every gate shut; one atom more is new money.
/// Red on bb66f112 (exempt = R: the fee part refused 141).
#[test]
fn beta_r7_rescue_bound_counts_the_pending_maintenance_fee() {
    const R: u128 = 1_000;
    let mut env = Env::gated();
    env.set_maintenance_fee(bg::BUILD_MAX_MAINTENANCE_FEE_PER_SLOT).expect("10/slot before any trade");
    let a = env.trader_without_deposit();
    seed_loss(&mut env, &a.portfolio, 0, -(R as i128), 0);
    seed_cancellable_close(&mut env, &a.portfolio, R);
    let s0 = env.slot();
    env.warp(s0 + 1_000);
    let need = im_shortfall_of(&env, &a.portfolio);
    println!("R7 pending-fee cure shortfall = {need}");
    assert!(need >= R + 10 * 1_000, "loss + 1,000 slots of fee: {need}");
    shut_every_gate(&mut env, &a);
    assert_err(&cure(&mut env, &a, need + 1), E_NOT_ALLOWLISTED, "one atom past it");
    cure_with(&mut env, &a, need, vec![]).expect("R + the pending fee, every gate shut, no suffix");
    assert!(close_canceled(&env, &a.portfolio), "cured");
}

/// Round 7 (base merge of #838): the HELD-flag form of tag 63 (`PushAuthMarkFlagged`) is
/// classified like PushAuthMark (the exhaustive classifier refused to compile until it was), so
/// the keeper's HELD pushes land on the gated build, with and without depth.
#[test]
fn beta_r7_held_auth_mark_push_passes_the_gate() {
    let mut env = Env::gated();
    env.push_auth_mark();
    for (held, depth) in [(true, None), (false, None), (true, Some((0u8, 1_000_000u64)))] {
        let (now_slot, observation_sequence, market_id) =
            (env.slot(), env.seqs().oracle_observation + 1, env.market_id());
        let (k, m) = (env.keeper.insecure_clone(), env.market);
        let r = env.send(
            ProgInstruction::PushAuthMarkFlagged {
                asset_index: 0,
                market_id,
                now_slot,
                mark_e6: PRICE,
                observation_sequence,
                depth,
                held,
            },
            vec![AccountMeta::new(k.pubkey(), true), AccountMeta::new(m, false)],
            &[&k],
        );
        if depth.is_none() {
            r.expect("HELD-flag push on the gated build");
        } else {
            // The depth form needs a depth source set (tag 63 depth rules, not the gate's).
            if let Err(e) = r {
                for code in 141..=153 {
                    assert!(!e.contains(&format!("Custom({code})")), "never a gate refusal: {e}");
                }
            }
        }
    }
}

/// Round 7 (council rc-prog832-r3 LOW 2, RC13): on a staged-mark market (EWMA_MARK; AUTH_MARK
/// and Hybrid take the same crank path) a trade moves `mark_ewma_e6` without touching the pushed
/// target, and the next crank stages it. The seed sets the mark to 0.5 as such a trade print
/// would: long 50 at 1.0 with 6.0 then needs loss 25.0 + IM 2.5 = 27.5 of equity, a 21.5 rescue,
/// never refused with every gate shut. Red on bb66f112 (the span ignored the mark: 141).
#[test]
fn beta_r7_rescue_after_an_ewma_mark_move_is_never_refused() {
    let mut env = Env::gated();
    let lp = env.lp();
    let a = env.trader_without_deposit();
    env.deposit(&a.kp, a.portfolio, 6_000_000).expect("A funds 6.0");
    env.push_auth_mark();
    env.open(&a, &lp, 50 * Q).expect("A long 50 at 1.0 (IM 5.0)");
    assert_eq!(im_shortfall_of(&env, &a.portfolio), 0, "A is above IM");
    let m = env.market;
    let mut ma = env.svm.get_account(&m).unwrap();
    let mut prof = state::read_asset_oracle_profile(&ma.data, 0).unwrap();
    assert_ne!(prof.oracle_target_price_e6, PRICE / 2);
    // The asset as an EWMA_MARK market (mode 2) whose trade-moved average sits at 0.5 while
    // the pushed / engine target stays 1.0 (AUTH_MARK keeps the two equal by construction).
    prof.oracle_mode = 2;
    prof.mark_ewma_halflife_slots = 1;
    prof.mark_ewma_e6 = PRICE / 2;
    state::write_asset_oracle_profile(&mut ma.data, 0, &prof).unwrap();
    env.svm.set_account(m, ma).unwrap();
    let short = im_shortfall_of(&env, &a.portfolio);
    println!("R7 IM shortfall after an EWMA mark move = {short}");
    assert!(short >= 21_500_000, "the bound covers the staged mark: {short}");
    shut_every_gate(&mut env, &a);
    assert_err(&env.deposit(&a.kp, a.portfolio, short + 1), E_NOT_ALLOWLISTED, "beyond the shortfall");
    let cu = env
        .deposit(&a.kp, a.portfolio, 21_500_000)
        .expect("the post-crank rescue, every gate shut");
    println!("R7 CU rescue after an EWMA mark move = {cu}");
}

fn fee_split_ix(env: &Env, creator: u16, lp: u16, ins: u16) -> (ProgInstruction, Vec<AccountMeta>) {
    (
        ProgInstruction::UpdateFeeSplit {
            creator_share_bps: creator,
            lp_share_bps: lp,
            insurance_share_bps: ins,
            authority_epoch: env.seqs().authority_epoch,
        },
        vec![AccountMeta::new(env.creator.pubkey(), true), AccountMeta::new(env.market, false)],
    )
}

fn set_fee_split(env: &mut Env, creator: u16, lp: u16, ins: u16) -> Result<u64, String> {
    let (ix, accts) = fee_split_ix(env, creator, lp, ins);
    let c = env.creator.insecure_clone();
    env.send(ix, accts, &[&c])
}

fn set_redirect(env: &mut Env, bps: u16) -> Result<u64, String> {
    let seq = env.seqs().fee_redirect + 1;
    let c = env.creator.insecure_clone();
    let m = env.market;
    env.send(
        ProgInstruction::UpdateFeeRedirectPolicy { redirect_bps: bps, policy_sequence: seq },
        vec![AccountMeta::new(c.pubkey(), true), AccountMeta::new(m, false)],
        &[&c],
    )
}

/// RC5-4 (council finding 4): once the market holds user money, tag 86 and the fee redirect
/// may only move in the LPs' favour (150); before any money the creator sets them freely.
/// Red on 934ce0e2 (the creator could zero the LP's take after deposits).
#[test]
fn beta_r5_lp_economics_only_in_the_lps_favour_once_money_is_in() {
    let mut env = Env::gated();
    // Defaults 1600 / 4800 / 1600. Before any user money: the creator may raise its share.
    set_fee_split(&mut env, 2_000, 4_400, 1_600).expect("pre-money: creator share up");
    set_redirect(&mut env, 500).expect("pre-money: redirect up");
    let _lp = env.lp(); // LP capital is now in the market.
    assert_err(&set_fee_split(&mut env, 2_100, 4_300, 1_600), E_FEE_RAISE, "creator share up");
    assert_err(&set_fee_split(&mut env, 2_000, 3_200, 2_800), E_FEE_RAISE, "LP share down");
    assert_err(&set_redirect(&mut env, 501), E_FEE_RAISE, "redirect up");
    set_fee_split(&mut env, 1_500, 4_900, 1_600).expect("creator down, LP up");
    set_fee_split(&mut env, 1_400, 4_900, 1_700).expect("creator down to insurance");
    set_redirect(&mut env, 100).expect("redirect down");
    let cfg = state::read_market_config_mode_and_capacity(&env.svm.get_account(&env.market).unwrap().data)
        .unwrap()
        .0;
    assert_eq!((cfg.creator_share_bps, cfg.lp_share_bps, cfg.fee_redirect_to_market_0_bps), (1_400, 4_900, 100));
}

/// RC5-7: the 1,000 bps trading-fee ceiling (pinned literally) and the launch ceiling on the
/// initial maintenance fee per slot, which also bounds every later tag-55 change on the beta.
#[test]
fn beta_r5_fee_ceilings_are_pinned_and_the_maintenance_fee_is_capped() {
    assert_eq!(bg::BUILD_MAX_TRADING_FEE_BPS, 1_000, "the literal 10% ceiling");
    let mut env = gated_bare();
    let dora = stranger(&mut env);
    let over = bg::BUILD_MAX_MAINTENANCE_FEE_PER_SLOT + 1;
    NEXT_MAINT_FEE.with(|c| c.set(over));
    let r = env.init_market_as(&dora, true);
    NEXT_MAINT_FEE.with(|c| c.set(bg::BUILD_MAX_MAINTENANCE_FEE_PER_SLOT));
    let ok = env.init_market_as(&dora, true);
    NEXT_MAINT_FEE.with(|c| c.set(0));
    assert_err(&r, E_LAUNCH_RULE, "initial maintenance fee above the ceiling");
    ok.expect("at the ceiling exactly");
    env.select_market(env.market);
    assert_err(&env.set_maintenance_fee(over), E_LAUNCH_RULE, "tag 55 above the ceiling");
    env.set_maintenance_fee(1).expect("lower");
}

/// RC5-6 (devnet RC default; final bond economics are Khubair's): a market whose oracle is
/// pushed by the PROTOCOL KEEPER (AUTH_MARK, authority handed to the gate's `mark_pusher`) never
/// forfeits its bond because the keeper stopped pushing: stale-resolved past the horizon, the
/// RELEASE is clean. A creator-pushed oracle that dies still forfeits
/// (`beta_r3_bond_refunded_on_clean_close_only_and_never_twice`). Red on 934ce0e2 (forfeited).
#[test]
fn beta_r5_keeper_outage_never_forfeits_the_bond() {
    let mut env = gated_bare();
    let ivy = stranger(&mut env);
    env.init_market_as(&ivy, true).unwrap();
    let m = env.market;
    env.configure_auth_mark().expect("ivy configures AUTH_MARK");
    env.hand_oracle_to_keeper();
    env.push_auth_mark();
    env.configure_stale_resolve(9_000, 5);
    let held = env.lamports(&market_pda(&m));
    let s = env.last_good_oracle_slot() + 10_000;
    env.warp(s);
    env.resolve_stale().expect("the keeper went dark: permissionless stale resolve");
    let (i0, t0) = (env.lamports(&ivy.pubkey()), env.lamports(&env.treasury));
    env.release(m, ivy.pubkey()).expect("release");
    assert_eq!(env.lamports(&env.treasury), t0, "RC5-6: nothing forfeited for the keeper's outage");
    assert_eq!(env.lamports(&ivy.pubkey()) - i0, held, "bond + rent refunded");
}
