// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
//! sync(a29033c) T3 (PLAN-delta-a29033c.md §3 R2, K3''): a Recovery asset whose SHORT side has
//! been retired to a pending obligation while ONE long still holds a real (current-epoch) leg and
//! its owner is absent. Which permissionless instruction makes progress, and can the asset reach
//! an exit (market Resolved / asset retired) and the funds leave without the long's owner?
//!
//! Real wrapper BPF in LiteSVM (env `P1_WRAPPER_SO`, default `target/deploy/percolator_prog.so`,
//! `cargo build-sbf --features devnet`). No matcher: positions are opened with TradeNoCpi.
//!
//! Market: two assets. Asset 0 is a healthy AUTH_MARK asset whose oracle authority keeps pushing
//! a fresh mark (the "keeper"); asset 1 is the one that goes to Recovery (admin SHUTDOWN).
//! The wrapper's stale-resolve clock (`cfg.last_good_oracle_slot`) mirrors ASSET 0 only, so a
//! live asset 0 holds the permissionless stale resolve off indefinitely.
//!
//! This is a design-level record (K3), not a bug hunt. Measured on 9b1a7970 (engine 514e416d):
//!
//! * State reached: SHUTDOWN -> asset 1 Recovery (market stays Live). S's owner-signed tag 43
//!   RETAINS S's leg as a pending obligation (oi_short 2e6 -> 0, pending_short 0 -> 1, leg stays
//!   attached with basis 0) because the long side still has a stored leg. L: long 2e6, real.
//! * `t3_unconfigured_market_cannot_put_an_asset_into_recovery`: without
//!   `ConfigurePermissionlessResolve`, SHUTDOWN refuses (9 InvalidInstruction:
//!   `force_close_delay_slots == 0`) and tag 64 refuses (21). SHUTDOWN is the only route into
//!   asset Recovery and the config cannot be set back to 0, so the brief's "Recovery asset +
//!   permissionless resolve NOT configured" state is unreachable. The operative analogue is
//!   "configured but never matures": a keeper keeps asset 0 fresh.
//! * `t3_facts_one_sided_residue_with_fresh_keeper` (asset 0 pushed every step, up to slot
//!   ~27k = 3x stale_slots): tag 64 either way 22 NonProgress (21 before the delay elapses);
//!   crank with asset-1 hint 22 (first call Ok, no state change); crank with asset-0 hint Ok,
//!   no change; tag 104 21; FinalizeResetSide Ok no-op; ResolveStalePermissionless 27 OracleStale;
//!   tag 43 on L by a stranger 8 Unauthorized. Asset/leg state byte-for-byte unchanged. S (owner
//!   PRESENT) cannot withdraw even 1 atom: 19 EngineStale. => strands.
//! * `recovery_one_sided_residue_exits_without_owner`: the property we would want. Was #[ignore]d
//!   as FINDING K3''; FIXED by sync d5d3ee7 (Khubair decision 4): tag 130
//!   `CloseRecoveryLegAtMark`, Toly d5d3ee75's Op 13 single-leg close, closes L without its owner
//!   after the force-close delay; S's obligation then clears by crank, the asset empties and S
//!   withdraws. The facts test below still records what the OTHER paths do on this state.
//! * `t3_facts_owner_tag43_and_admin_resolve_are_the_exits`: L's owner tag 43 detaches L; one
//!   permissionless crank of S then clears S's obligation and S withdraws in full. Or the market
//!   authority's ResolveMarket -> Resolved; then L is closed UNSIGNED after the force-close delay
//!   and paid in full to L's own token account, and S is paid in full.
//! * `t3_control_matured_stale_resolve_pays_everyone_without_owner`: no asset-0 pushes, so the
//!   stale resolve matures after 9000 slots (refused at 4500). Resolved. S's signed CloseResolved
//!   is ProgressOnly (Ok, pays 0, obligation leg still attached) until L's account is closed; L's
//!   unsigned close is 6 ExpectedSigner before the delay, then pays L in full; then S is paid in
//!   full. No L signature anywhere.
use litesvm::LiteSVM;
use percolator::{AssetLifecycleV16, MarketModeV16, SideV16, POS_SCALE};
use percolator_prog::{
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    processor::{ASSET_ACTION_ACTIVATE, ASSET_ACTION_SHUTDOWN},
    state,
};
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

const Q: i128 = POS_SCALE as i128;
const PRICE: u64 = 1_000_000;
const DEPOSIT: u128 = 1_000_000_000_000;
const RA: u16 = 1; // the asset that goes to Recovery
const STALE_SLOTS: u64 = 9_000; // MIN_PERMISSIONLESS_RESOLVE_STALE_SLOTS
const FORCE_CLOSE_DELAY: u64 = 5;

fn wrapper_path() -> PathBuf {
    if let Some(p) = std::env::var_os("P1_WRAPPER_SO") {
        return PathBuf::from(p);
    }
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("target/deploy/percolator_prog.so");
    assert!(
        p.exists(),
        "wrapper BPF not found at {p:?}; cargo build-sbf --features devnet"
    );
    p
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
        let candidate = registry
            .expect("registry entry")
            .path()
            .join("litesvm-0.1.0/src/spl/programs/spl_token-3.5.0.so");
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
        &[
            vault_authority.as_ref(),
            spl_token::ID.as_ref(),
            mint.as_ref(),
        ],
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

/// Short error string: the `Custom(n)` / instruction error tail of a LiteSVM failure.
fn code(r: &Result<u64, String>) -> String {
    match r {
        Ok(_) => "Ok".into(),
        Err(e) => e
            .split("err: ")
            .nth(1)
            .unwrap_or(e)
            .chars()
            .take(80)
            .collect(),
    }
}

struct Env {
    svm: LiteSVM,
    program_id: Pubkey,
    payer: Keypair,
    admin: Keypair,
    market: Pubkey,
    mint: Pubkey,
    vault: Pubkey,
    vault_authority: Pubkey,
    portfolio_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct AssetSnap {
    lifecycle: AssetLifecycleV16,
    oi_long: u128,
    oi_short: u128,
    stored_long: u64,
    stored_short: u64,
    pending_long: u64,
    pending_short: u64,
    mode_long: percolator::SideModeV16,
    mode_short: percolator::SideModeV16,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct LegSnap {
    active: bool,
    side: Option<SideV16>,
    basis: i128,
    epoch_snap: u64,
    capital: u128,
    pnl: i128,
}

impl Env {
    fn new(configure_resolve: bool) -> Self {
        let mut svm = LiteSVM::new();
        let program_id = percolator_prog::id();
        svm.add_program(
            program_id,
            &std::fs::read(wrapper_path()).expect("wrapper BPF"),
        );
        svm.add_program(
            spl_token::ID,
            &std::fs::read(spl_token_program_path()).expect("token BPF"),
        );
        let payer = Keypair::new();
        let admin = Keypair::new();
        let market_kp = Keypair::new();
        let market = market_kp.pubkey();
        let mint = Pubkey::new_unique();
        let vault_authority =
            Pubkey::find_program_address(&[b"vault", market.as_ref()], &program_id).0;
        let vault = canonical_vault_ata(&vault_authority, &mint);
        svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
        svm.airdrop(&admin.pubkey(), 1_000_000_000).unwrap();
        let acct = |data: Vec<u8>, owner: Pubkey| Account {
            lamports: 1_000_000_000,
            data,
            owner,
            executable: false,
            rent_epoch: 0,
        };
        svm.set_account(mint, acct(make_mint_data(), spl_token::ID))
            .unwrap();
        svm.set_account(
            vault,
            acct(make_token_data(mint, vault_authority, 0), spl_token::ID),
        )
        .unwrap();
        svm.set_account(
            market,
            acct(
                vec![0u8; state::market_account_len_for_capacity(1).unwrap()],
                program_id,
            ),
        )
        .unwrap();
        let mut env = Self {
            svm,
            program_id,
            payer,
            admin: admin.insecure_clone(),
            market,
            mint,
            vault,
            vault_authority,
            portfolio_len: state::portfolio_account_len_for_market_slots(1).unwrap(),
        };
        env.svm.warp_to_slot(1);
        env.send(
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
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, true),
                AccountMeta::new_readonly(mint, false),
            ],
            &[&admin, &market_kp],
        )
        .expect("init market");
        env.activate(RA);
        if configure_resolve {
            env.configure_resolve()
                .expect("configure permissionless resolve");
        }
        env.configure_auth_mark(0).expect("auth mark asset 0");
        env.configure_auth_mark(RA).expect("auth mark asset 1");
        env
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
            .map(|m| m.compute_units_consumed)
            .map_err(|e| format!("{e:?}"))
    }

    fn slot(&self) -> u64 {
        self.svm.get_sysvar::<Clock>().slot
    }

    fn warp(&mut self, by: u64) {
        let s = self.slot() + by;
        self.svm.warp_to_slot(s);
    }

    fn mdata(&self) -> Vec<u8> {
        self.svm.get_account(&self.market).unwrap().data
    }

    fn activate(&mut self, asset_index: u16) {
        let (_, market_id) = state::read_asset_lifecycle_generation_preflight(
            &self.mdata(),
            asset_index as usize,
            true,
        )
        .unwrap();
        let admin = self.admin.insecure_clone();
        let now_slot = self.slot();
        let m = self.market;
        self.send(
            ProgInstruction::UpdateAssetLifecycle {
                market_id,
                action: ASSET_ACTION_ACTIVATE,
                asset_index,
                authority_epoch: 0,
                now_slot,
                initial_price: PRICE,
                max_init_fee: u128::MAX,
                insurance_authority: admin.pubkey().to_bytes(),
                insurance_operator: admin.pubkey().to_bytes(),
                backing_bucket_authority: admin.pubkey().to_bytes(),
                oracle_authority: admin.pubkey().to_bytes(),
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
            ],
            &[&admin],
        )
        .expect("activate asset");
    }

    /// Admin SHUTDOWN of asset `RA`: the only route into asset lifecycle Recovery.
    fn shutdown(&mut self) -> Result<u64, String> {
        let data = self.mdata();
        let (market_id, _) =
            state::read_asset_lifecycle_generation_preflight(&data, RA as usize, false).unwrap();
        let authority_epoch = state::read_asset_control_sequences(&data, 0)
            .unwrap()
            .authority_epoch;
        let admin = self.admin.insecure_clone();
        let now_slot = self.slot();
        let m = self.market;
        self.send(
            ProgInstruction::UpdateAssetLifecycle {
                market_id,
                action: ASSET_ACTION_SHUTDOWN,
                asset_index: RA,
                authority_epoch,
                now_slot,
                initial_price: 0,
                max_init_fee: u128::MAX,
                insurance_authority: admin.pubkey().to_bytes(),
                insurance_operator: admin.pubkey().to_bytes(),
                backing_bucket_authority: admin.pubkey().to_bytes(),
                oracle_authority: admin.pubkey().to_bytes(),
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
            ],
            &[&admin],
        )
    }

    fn configure_resolve(&mut self) -> Result<u64, String> {
        let data = self.mdata();
        let asset_generation_frontier = state::read_asset_generation_frontier(&data).unwrap();
        let policy_sequence = state::read_asset_control_sequences(&data, 0)
            .unwrap()
            .permissionless_resolve
            + 1;
        let admin = self.admin.insecure_clone();
        let m = self.market;
        self.send(
            ProgInstruction::ConfigurePermissionlessResolve {
                asset_generation_frontier,
                stale_slots: STALE_SLOTS,
                force_close_delay_slots: FORCE_CLOSE_DELAY,
                policy_sequence,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
            ],
            &[&admin],
        )
    }

    fn market_id(&self, asset: u16) -> u64 {
        state::read_market_trade_preflight(&self.mdata(), asset as usize)
            .unwrap()
            .3
    }

    fn oracle_seq(&self, asset: u16) -> u64 {
        state::read_asset_control_sequences(&self.mdata(), asset as usize)
            .unwrap()
            .oracle_observation
    }

    fn configure_auth_mark(&mut self, asset: u16) -> Result<u64, String> {
        let (now_slot, observation_sequence, market_id) = (
            self.slot(),
            self.oracle_seq(asset) + 1,
            self.market_id(asset),
        );
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::ConfigureAuthMark {
                asset_index: asset,
                market_id,
                now_slot,
                initial_mark_e6: PRICE,
                observation_sequence,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
            ],
            &[&admin],
        )
    }

    /// The oracle authority's push (the "keeper"). Not part of any user's exit path.
    fn push(&mut self, asset: u16) -> Result<u64, String> {
        self.push_mark(asset, PRICE)
    }

    /// `push` at a chosen mark (R6 / issue #31 fixture).
    fn push_mark(&mut self, asset: u16, mark_e6: u64) -> Result<u64, String> {
        let (now_slot, observation_sequence, market_id) = (
            self.slot(),
            self.oracle_seq(asset) + 1,
            self.market_id(asset),
        );
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::PushAuthMark {
                asset_index: asset,
                market_id,
                now_slot,
                mark_e6,
                observation_sequence,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
            ],
            &[&admin],
        )
    }

    fn identity(&self, portfolio: Pubkey) -> (u64, u64, u64) {
        let data = self.svm.get_account(&portfolio).unwrap().data;
        (
            state::read_portfolio_id(&data).unwrap(),
            state::read_portfolio_matcher_sequence(&data).unwrap(),
            state::read_portfolio_position_epoch(&data).unwrap(),
        )
    }

    fn portfolio(&mut self, owner: &Keypair) -> Pubkey {
        self.portfolio_with(owner, DEPOSIT)
    }

    /// `portfolio` with a chosen deposit (R6 / issue #31 fixture).
    fn portfolio_with(&mut self, owner: &Keypair, deposit: u128) -> Pubkey {
        let kp = Keypair::new();
        let portfolio = kp.pubkey();
        self.svm.airdrop(&owner.pubkey(), 1_000_000_000).unwrap();
        self.svm
            .set_account(
                portfolio,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; self.portfolio_len],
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
            &[owner, &kp],
        )
        .expect("init portfolio");
        let source = Pubkey::new_unique();
        self.svm
            .set_account(
                source,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(self.mint, owner.pubkey(), deposit as u64),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let (portfolio_id, expected_sequence, _) = self.identity(portfolio);
        let vault = self.vault;
        self.send(
            ProgInstruction::Deposit {
                portfolio_id,
                expected_sequence,
                amount: deposit,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(source, false),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[owner],
        )
        .expect("deposit");
        portfolio
    }

    fn trade(
        &mut self,
        la: (&Keypair, Pubkey),
        sb: (&Keypair, Pubkey),
        size_q: i128,
    ) -> Result<u64, String> {
        self.trade_at(la, sb, size_q, PRICE)
    }

    /// `trade` at a chosen execution price (R6 / issue #31 fixture).
    fn trade_at(
        &mut self,
        la: (&Keypair, Pubkey),
        sb: (&Keypair, Pubkey),
        size_q: i128,
        exec_price: u64,
    ) -> Result<u64, String> {
        let (a_id, _, a_ep) = self.identity(la.1);
        let (b_id, _, b_ep) = self.identity(sb.1);
        let market_id = self.market_id(RA);
        let m = self.market;
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_ep,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_ep,
                market_id,
                asset_index: RA,
                size_q,
                exec_price,
                fee_bps: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(la.0.pubkey(), true),
                AccountMeta::new(sb.0.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(la.1, false),
                AccountMeta::new(sb.1, false),
            ],
            &[la.0, sb.0],
        )
    }

    /// Tag 43, signed by `signer` (the owner, or a stranger for the negative probe).
    fn forfeit(
        &mut self,
        signer: &Keypair,
        portfolio: Pubkey,
        budget: u128,
    ) -> Result<u64, String> {
        let (pid, _, pep) = self.identity(portfolio);
        let m = self.market;
        self.send(
            ProgInstruction::ForfeitRecoveryLeg {
                portfolio_id: pid,
                position_epoch: pep,
                asset_index: RA,
                b_loss_atom_budget: budget,
            },
            vec![
                AccountMeta::new(signer.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
            ],
            &[signer],
        )
    }

    /// Tag 5, permissionless (fee payer only).
    fn crank(&mut self, portfolio: Pubkey, hint: u16) -> Result<u64, String> {
        let now_slot = self.slot();
        let (payer, m) = (self.payer.pubkey(), self.market);
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot,
                observations: vec![CrankObservationHint {
                    asset_index: hint,
                    oracle_accounts: 0,
                }],
            },
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
            ],
            &[],
        )
    }

    /// Tag 64, permissionless (any signer).
    fn tag64(&mut self, a: Pubkey, b: Pubkey) -> Result<u64, String> {
        let cranker = Keypair::new();
        let now_slot = self.slot();
        let m = self.market;
        self.send(
            ProgInstruction::ForceCloseAbandonedAsset {
                asset_index: RA,
                now_slot,
                close_q: u128::MAX,
            },
            vec![
                AccountMeta::new(cranker.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(a, false),
                AccountMeta::new(b, false),
            ],
            &[&cranker],
        )
    }

    /// Tag 130 `CloseRecoveryLegAtMark` (sync d5d3ee7 K3''): permissionless single-leg close at
    /// the frozen mark; a fresh cranker signs only as fee payer.
    fn tag130(&mut self, p: Pubkey) -> Result<u64, String> {
        let cranker = Keypair::new();
        let now_slot = self.slot();
        let m = self.market;
        self.send(
            ProgInstruction::CloseRecoveryLegAtMark {
                asset_index: RA,
                now_slot,
            },
            vec![
                AccountMeta::new(cranker.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(p, false),
            ],
            &[&cranker],
        )
    }

    /// Tag 104, permissionless (no signer).
    fn tag104(&mut self, target: Pubkey) -> Result<u64, String> {
        let (pid, _, pep) = self.identity(target);
        let now_slot = self.slot();
        let (m, mint) = (self.market, self.mint);
        self.send(
            ProgInstruction::AdlWindDown {
                now_slot,
                asset_index: RA,
                portfolio_id: pid,
                position_epoch: pep,
            },
            vec![
                AccountMeta::new_readonly(Pubkey::new_unique(), false),
                AccountMeta::new(m, false),
                AccountMeta::new(target, false),
                AccountMeta::new_readonly(mint, false),
            ],
            &[],
        )
    }

    fn finalize(&mut self, side: u8) -> Result<u64, String> {
        let m = self.market;
        self.send(
            ProgInstruction::FinalizeResetSide {
                asset_index: RA,
                side,
            },
            vec![AccountMeta::new(m, false)],
            &[],
        )
    }

    fn stale_resolve(&mut self) -> Result<u64, String> {
        let now_slot = self.slot();
        let m = self.market;
        self.send(
            ProgInstruction::ResolveStalePermissionless { now_slot },
            vec![AccountMeta::new(m, false)],
            &[],
        )
    }

    fn token_account(&mut self, owner: Pubkey) -> Pubkey {
        let k = Pubkey::new_unique();
        self.svm
            .set_account(
                k,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(self.mint, owner, 0),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        k
    }

    fn token_amount(&self, k: Pubkey) -> u64 {
        TokenAccount::unpack(&self.svm.get_account(&k).unwrap().data)
            .unwrap()
            .amount
    }

    fn withdraw(
        &mut self,
        owner: &Keypair,
        portfolio: Pubkey,
        dest: Pubkey,
        amount: u128,
    ) -> Result<u64, String> {
        let (pid, seq, _) = self.identity(portfolio);
        let (m, vault, va) = (self.market, self.vault, self.vault_authority);
        self.send(
            ProgInstruction::Withdraw {
                portfolio_id: pid,
                expected_sequence: seq,
                amount,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(va, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[owner],
        )
    }

    /// Tag 30. `signer = None`: the owner key is passed UNSIGNED (permissionless after the
    /// force-close delay); the payout still goes only to a token account the owner owns.
    fn close_resolved(
        &mut self,
        owner: Pubkey,
        signer: Option<&Keypair>,
        portfolio: Pubkey,
        dest: Pubkey,
    ) -> Result<u64, String> {
        let (m, vault, va) = (self.market, self.vault, self.vault_authority);
        let signers: Vec<&Keypair> = signer.into_iter().collect();
        let mut metas = vec![
            AccountMeta::new(owner, signer.is_some()),
            AccountMeta::new(m, false),
            AccountMeta::new(portfolio, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(va, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ];
        if signer.is_none() {
            // GH#496: an unsigned payout proves "not NFT-escrowed" with the market's (absent,
            // system-owned) NFT registry PDA at index 7.
            let (reg, _) = state::derive_nft_registry(&self.program_id, &m);
            metas.push(AccountMeta::new_readonly(reg, false));
        }
        self.send(
            ProgInstruction::CloseResolved {
                fee_rate_per_slot: 0,
            },
            metas,
            &signers,
        )
    }

    /// CloseResolved until it pays (bounded), with permissionless cranks of both accounts between
    /// attempts. Logs each step. Returns the last result.
    fn close_until_paid(
        &mut self,
        tag: &str,
        owner: Pubkey,
        signer: Option<&Keypair>,
        p: Pubkey,
        other: Pubkey,
        dest: Pubkey,
    ) -> Result<u64, String> {
        let mut r = Err("not run".to_string());
        for i in 0..6 {
            r = self.close_resolved(owner, signer, p, dest);
            eprintln!(
                "[{tag}] CloseResolved #{i} -> {} paid {} leg {:?}",
                code(&r),
                self.token_amount(dest),
                self.leg(p)
            );
            if self.token_amount(dest) != 0 {
                break;
            }
            let a = self.crank(p, RA);
            let b = self.crank(other, RA);
            eprintln!("[{tag}]   crank self -> {} other -> {}", code(&a), code(&b));
        }
        r
    }

    fn mode(&self) -> MarketModeV16 {
        state::read_market(&self.mdata()).unwrap().1.mode
    }

    fn asset(&self) -> AssetSnap {
        let a = state::read_market(&self.mdata()).unwrap().1.assets[RA as usize];
        AssetSnap {
            lifecycle: a.lifecycle,
            oi_long: a.oi_eff_long_q,
            oi_short: a.oi_eff_short_q,
            stored_long: a.stored_pos_count_long,
            stored_short: a.stored_pos_count_short,
            pending_long: a.pending_obligation_count_long,
            pending_short: a.pending_obligation_count_short,
            mode_long: a.mode_long,
            mode_short: a.mode_short,
        }
    }

    fn leg(&self, portfolio: Pubkey) -> LegSnap {
        let p = state::read_portfolio(&self.svm.get_account(&portfolio).unwrap().data).unwrap();
        let l = p
            .legs
            .iter()
            .find(|l| l.active && l.asset_index == RA as u32);
        LegSnap {
            active: l.is_some(),
            side: l.map(|l| l.side),
            basis: l.map(|l| l.basis_pos_q).unwrap_or(0),
            epoch_snap: l.map(|l| l.epoch_snap).unwrap_or(0),
            capital: p.capital,
            pnl: p.pnl,
        }
    }
}

/// The T3 state. Returns (env, long owner, long portfolio, short owner, short portfolio).
/// L (long 2Q) vs S (short 2Q) on asset 1; admin SHUTDOWN -> Recovery; S's owner forfeits with
/// tag 43, which RETAINS S's leg as a pending obligation (the opposite side still has a stored
/// leg); L's owner then disappears.
fn one_sided_residue() -> (Env, Keypair, Pubkey, Keypair, Pubkey) {
    let mut env = Env::new(true);
    let (lo, so) = (Keypair::new(), Keypair::new());
    let l = env.portfolio(&lo);
    let s = env.portfolio(&so);
    env.warp(1);
    env.push(0).expect("push 0");
    env.push(RA).expect("push 1");
    env.trade((&lo, l), (&so, s), 2 * Q)
        .expect("L long 2Q vs S short 2Q");
    env.warp(1);
    env.push(0).expect("push 0");
    env.push(RA).expect("push 1");
    let r = env.shutdown();
    eprintln!("[t3] admin SHUTDOWN asset 1 -> {}", code(&r));
    r.expect("shutdown");
    assert_eq!(env.asset().lifecycle, AssetLifecycleV16::Recovery);
    assert_eq!(
        env.mode(),
        MarketModeV16::Live,
        "market stays Live; only asset 1 is in Recovery"
    );
    let before = env.asset();
    let mut r = env.forfeit(&so, s, 1);
    if r.is_err() {
        // make S's account current first (permissionless), then retry once
        eprintln!("[t3] S tag43 (first) -> {}; cranking S", code(&r));
        let _ = env.crank(s, RA);
        r = env.forfeit(&so, s, 1);
    }
    eprintln!("[t3] S owner tag43 forfeit -> {}", code(&r));
    r.expect("S forfeit");
    let after = env.asset();
    eprintln!("[t3] asset before forfeit {before:?}");
    eprintln!("[t3] asset after  forfeit {after:?}");
    eprintln!("[t3] L leg {:?}", env.leg(l));
    eprintln!("[t3] S leg {:?}", env.leg(s));
    (env, lo, l, so, s)
}

/// One sweep of every permissionless instruction over the T3 state. Returns the per-path
/// results (label, result) for the caller to assert or print.
fn sweep(env: &mut Env, l: Pubkey, s: Pubkey, tag: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let r = env.tag64(l, s);
    out.push(("tag64(L,S)", code(&r)));
    let r = env.tag64(s, l);
    out.push(("tag64(S,L)", code(&r)));
    let r = env.crank(l, RA);
    out.push(("crank L hint1", code(&r)));
    let r = env.crank(s, RA);
    out.push(("crank S hint1", code(&r)));
    let r = env.crank(l, 0);
    out.push(("crank L hint0", code(&r)));
    let r = env.crank(s, 0);
    out.push(("crank S hint0", code(&r)));
    let r = env.tag104(l);
    out.push(("tag104 L", code(&r)));
    let r = env.tag104(s);
    out.push(("tag104 S", code(&r)));
    let r = env.finalize(0);
    out.push(("finalize long", code(&r)));
    let r = env.finalize(1);
    out.push(("finalize short", code(&r)));
    let r = env.stale_resolve();
    out.push(("stale resolve", code(&r)));
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let r = env.forfeit(&stranger, l, 1);
    out.push(("tag43 L by stranger", code(&r)));
    for (k, v) in &out {
        eprintln!("[t3 {tag}] {k:<22} -> {v}");
    }
    eprintln!("[t3 {tag}] mode {:?} asset {:?}", env.mode(), env.asset());
    eprintln!("[t3 {tag}] L {:?} | S {:?}", env.leg(l), env.leg(s));
    out
}

fn get<'a>(v: &'a [(&'static str, String)], k: &str) -> &'a str {
    &v.iter().find(|(a, _)| *a == k).unwrap().1
}

// -------------------------------------------------------------------------------------------

#[test]
fn t3_unconfigured_market_cannot_put_an_asset_into_recovery() {
    let mut env = Env::new(false);
    let (lo, so) = (Keypair::new(), Keypair::new());
    let l = env.portfolio(&lo);
    let s = env.portfolio(&so);
    env.warp(1);
    env.push(0).unwrap();
    env.push(RA).unwrap();
    env.trade((&lo, l), (&so, s), 2 * Q).expect("trade");
    env.warp(1);
    env.push(0).unwrap();
    env.push(RA).unwrap();
    let r = env.shutdown();
    eprintln!(
        "[t3-unconf] admin SHUTDOWN without ConfigurePermissionlessResolve -> {}",
        code(&r)
    );
    assert!(r.is_err(), "SHUTDOWN requires force_close_delay_slots != 0");
    assert!(
        code(&r).contains("Custom(9)"),
        "InvalidInstruction (9): {}",
        code(&r)
    );
    assert_eq!(
        env.asset().lifecycle,
        AssetLifecycleV16::Active,
        "no route into asset Recovery"
    );
    let r = env.tag64(l, s);
    eprintln!("[t3-unconf] tag 64 -> {}", code(&r));
    assert!(
        code(&r).contains("Custom(21)"),
        "EngineLockActive (21): {}",
        code(&r)
    );
}

/// The facts on the T3 state while asset 0's oracle is kept fresh (stale resolve never matures).
/// Every assertion is the CURRENT behaviour, measured.
#[test]
fn t3_facts_one_sided_residue_with_fresh_keeper() {
    let (mut env, _lo, l, so, s) = one_sided_residue();
    let a = env.asset();
    // The state the brief asks for: short side retired to a pending obligation, long real.
    assert_eq!(a.oi_short, 0, "short side owns no effective OI");
    assert_eq!(
        a.pending_short, 1,
        "S's leg is retained as a pending obligation"
    );
    assert!(a.oi_long > 0, "the long side still owns effective OI");
    assert_eq!(a.stored_long, 1);
    let ll = env.leg(l);
    assert!(
        ll.active && ll.side == Some(SideV16::Long) && ll.basis > 0,
        "L holds a real leg"
    );
    assert!(env.leg(s).active, "S's obligation leg is still attached");

    let mut last = Vec::new();
    for (i, by) in [1u64, 10, 100, STALE_SLOTS, 2 * STALE_SLOTS]
        .into_iter()
        .enumerate()
    {
        env.warp(by);
        env.push(0).expect("keeper pushes asset 0");
        let tag = format!("fresh-keeper step{i} slot{}", env.slot());
        last = sweep(&mut env, l, s, &tag);
        // Nothing changes the T3 state.
        assert_eq!(env.asset(), a, "asset state unchanged at {tag}");
        assert_eq!(env.leg(l).basis, ll.basis, "L leg unchanged at {tag}");
        assert_eq!(env.mode(), MarketModeV16::Live);
    }
    // Per-path facts at the last step (slot > 2 * STALE_SLOTS, asset 0 fresh). Codes:
    // 22 EngineNonProgress, 21 EngineLockActive, 27 OracleStale, 8 Unauthorized.
    let c = |k: &str| get(&last, k).to_string();
    assert!(
        c("tag64(L,S)").contains("Custom(22)"),
        "tag 64: close_q = min(.., eff(S)=0, oi_short=0) = 0 -> NonProgress"
    );
    assert!(c("tag64(S,L)").contains("Custom(22)"));
    assert!(
        c("crank L hint1").contains("Custom(22)"),
        "crank on the Recovery asset: nothing to do"
    );
    assert!(c("crank S hint1").contains("Custom(22)"));
    assert_eq!(
        c("crank L hint0"),
        "Ok",
        "crank with the healthy-asset hint succeeds but touches nothing on asset 1"
    );
    assert!(
        c("tag104 L").contains("Custom(21)"),
        "tag 104 is for ADL reduce-only on a Live asset, not Recovery"
    );
    assert!(c("tag104 S").contains("Custom(21)"));
    assert_eq!(
        c("finalize long"),
        "Ok",
        "FinalizeResetSide is an Ok no-op (no side is ResetPending)"
    );
    assert_eq!(c("finalize short"), "Ok");
    assert!(
        c("stale resolve").contains("Custom(27)"),
        "stale resolve never matures while asset 0 is fresh"
    );
    assert!(
        c("tag43 L by stranger").contains("Custom(8)"),
        "tag 43 is owner-signed"
    );

    // S (owner present) cannot take its capital out while its obligation leg is attached.
    let dest = env.token_account(so.pubkey());
    let cap = env.leg(s).capital;
    let r = env.withdraw(&so, s, dest, cap);
    eprintln!("[t3 facts] S withdraw all capital {cap} -> {}", code(&r));
    let r1 = env.withdraw(&so, s, dest, 1);
    eprintln!("[t3 facts] S withdraw 1 atom -> {}", code(&r1));
    eprintln!("[t3 facts] S token balance {}", env.token_amount(dest));
    assert!(
        code(&r).contains("Custom(19)"),
        "S full withdraw refused EngineStale: {}",
        code(&r)
    );
    assert!(
        code(&r1).contains("Custom(19)"),
        "even 1 atom is refused: {}",
        code(&r1)
    );
    assert_eq!(
        env.token_amount(dest),
        0,
        "S's capital is locked while the asset sits in Recovery"
    );
}

/// The property K3'' asks about: from the T3 state, with the long owner absent and the market
/// otherwise alive (asset 0 fresh), the asset reaches an exit and every party's funds can leave
/// with no owner-L signature. FINDING if this does not hold.
#[test]
fn recovery_one_sided_residue_exits_without_owner() {
    let (mut env, _lo, l, so, s) = one_sided_residue();
    let l_equity_before = {
        let ll = env.leg(l);
        ll.capital as i128 + ll.pnl
    };
    let mut closed_at = None;
    for by in [1u64, 10, 100, STALE_SLOTS, 2 * STALE_SLOTS] {
        env.warp(by);
        env.push(0).expect("keeper pushes asset 0");
        // sync d5d3ee7 K3'' (Toly d5d3ee75 Op 13): anyone closes L's single leg at the frozen
        // mark once the force-close delay has passed. Before it, refused (21).
        if env.leg(l).active && env.leg(l).basis != 0 {
            let r = env.tag130(l);
            eprintln!("[t3 want] tag130 L at slot {} -> {}", env.slot(), code(&r));
            if let Ok(cu) = r {
                eprintln!("[t3 want] tag130 CU {cu}");
                closed_at.get_or_insert(env.slot());
            } else {
                assert!(
                    code(&r).contains("Custom(21)"),
                    "only the delay refuses: {}",
                    code(&r)
                );
            }
        }
        // S's leg is a zero-basis obligation: tag 130 refuses it (InvalidLeg), the crank clears it.
        let _ = sweep(&mut env, l, s, "want");
    }
    assert!(closed_at.is_some(), "tag 130 closed L without L's owner");
    let ll = env.leg(l);
    assert!(
        ll.capital as i128 + ll.pnl >= l_equity_before,
        "L keeps its result at the frozen mark (flat price: nothing lost, nothing forfeited)"
    );
    let a = env.asset();
    // "Exit" for one asset of a Live multi-asset market, stated exactly (council r1 finding 10):
    // the asset holds no position on either side -- Toly's resolve precondition
    // (Program.lean:1988-1991: all OI / raw basis / active legs zero) -- and neither account
    // still holds a leg on it. Departure (spec.md K3'' (i)): the emptied asset STAYS in
    // Recovery (Toly resolves permissionlessly; ours leaves RETIRE of the empty slot to the
    // market authority, which moves no funds). Both facts are asserted, not either/or.
    let empty = a.oi_long == 0
        && a.oi_short == 0
        && a.stored_long == 0
        && a.stored_short == 0
        && a.pending_long == 0
        && a.pending_short == 0;
    assert!(
        empty,
        "asset 1 emptied without the long owner: {a:?} {:?}",
        env.mode()
    );
    assert!(!env.leg(l).active, "L holds no leg on asset 1");
    assert!(!env.leg(s).active, "S holds no leg on asset 1");
    assert_eq!(
        env.mode(),
        MarketModeV16::Live,
        "market stays Live (asset-level exit)"
    );
    assert_eq!(
        a.lifecycle,
        AssetLifecycleV16::Recovery,
        "documented departure (i): the empty asset stays Recovery until the authority retires it"
    );
    let dest = env.token_account(so.pubkey());
    let cap = env.leg(s).capital;
    let r = if env.mode() == MarketModeV16::Resolved {
        env.close_resolved(so.pubkey(), Some(&so), s, dest)
    } else {
        env.withdraw(&so, s, dest, cap)
    };
    assert!(r.is_ok(), "S gets its funds out: {}", code(&r));
}

/// Control: same T3 state, but nobody pushes asset 0 any more, so the configured stale resolve
/// matures. Then everything exits with no owner-L signature.
#[test]
fn t3_control_matured_stale_resolve_pays_everyone_without_owner() {
    let (mut env, lo, l, so, s) = one_sided_residue();
    // before maturity: refused
    env.warp(STALE_SLOTS / 2);
    let r = env.stale_resolve();
    eprintln!(
        "[t3 ctrl] stale resolve at +{} -> {}",
        STALE_SLOTS / 2,
        code(&r)
    );
    assert!(r.is_err());
    env.warp(STALE_SLOTS);
    let r = env.stale_resolve();
    eprintln!("[t3 ctrl] stale resolve after maturity -> {}", code(&r));
    r.expect("permissionless stale resolve matures");
    assert_eq!(env.mode(), MarketModeV16::Resolved);

    // S (present) closes, owner-signed.
    let s_dest = env.token_account(so.pubkey());
    let s_cap = env.leg(s).capital;
    let rs = env.close_until_paid("t3 ctrl S signed", so.pubkey(), Some(&so), s, l, s_dest);
    // Measured: while L's real leg is still open, S's resolved close is ProgressOnly (Ok, pays 0)
    // and S's obligation leg stays attached; cranks refuse (21).
    assert!(rs.is_ok());
    assert_eq!(
        env.token_amount(s_dest),
        0,
        "S cannot be paid before L's account is closed"
    );
    assert!(env.leg(s).active, "S's obligation leg still attached");

    // L (absent): before the force-close delay an unsigned close is refused...
    let l_dest = env.token_account(lo.pubkey());
    let l_cap = env.leg(l).capital;
    let r0 = env.close_resolved(lo.pubkey(), None, l, l_dest);
    eprintln!(
        "[t3 ctrl] L CloseResolved unsigned, before delay -> {}",
        code(&r0)
    );
    assert!(
        code(&r0).contains("Custom(6)"),
        "ExpectedSigner before the delay: {}",
        code(&r0)
    );
    // ...after it, anyone closes L and the payout lands in L's own token account.
    env.warp(FORCE_CLOSE_DELAY + 1);
    let r = env.close_until_paid("t3 ctrl L unsigned", lo.pubkey(), None, l, s, l_dest);
    if env.token_amount(s_dest) == 0 {
        let _ = env.close_until_paid(
            "t3 ctrl S signed (after L)",
            so.pubkey(),
            Some(&so),
            s,
            l,
            s_dest,
        );
    }
    eprintln!(
        "[t3 ctrl] final: L paid {} of {l_cap}, S paid {} of {s_cap}; S first close {}",
        env.token_amount(l_dest),
        env.token_amount(s_dest),
        code(&rs)
    );
    assert!(
        r.is_ok(),
        "L closes with no L signature after the delay: {}",
        code(&r)
    );
    assert_eq!(
        env.token_amount(l_dest) as u128,
        l_cap,
        "L is paid its full capital, to L's own token account"
    );
    assert_eq!(
        env.token_amount(s_dest) as u128,
        s_cap,
        "S is paid its full capital once L is closed"
    );
    assert!(!env.leg(l).active && !env.leg(s).active);
}

/// The non-permissionless exits named in the FINDING, measured on the same state with asset 0
/// kept fresh: (a) the long owner's own tag 43; (b) the market authority's ResolveMarket.
#[test]
fn t3_facts_owner_tag43_and_admin_resolve_are_the_exits() {
    // (a) owner tag 43 on L.
    let (mut env, lo, l, so, s) = one_sided_residue();
    env.warp(10);
    env.push(0).unwrap();
    let mut r = env.forfeit(&lo, l, 1);
    if r.is_err() {
        eprintln!("[t3 exits] L owner tag43 (first) -> {}", code(&r));
        let _ = env.crank(l, RA);
        r = env.forfeit(&lo, l, 1);
    }
    eprintln!(
        "[t3 exits] L owner tag43 -> {} ; asset {:?} ; L {:?} ; S {:?}",
        code(&r),
        env.asset(),
        env.leg(l),
        env.leg(s)
    );
    assert!(r.is_ok(), "the owner's tag 43 is accepted: {}", code(&r));
    let after_l = env.asset();
    // Then what can S do?
    for _ in 0..3 {
        let a = env.crank(s, RA);
        let b = env.crank(l, RA);
        let f0 = env.finalize(0);
        let f1 = env.finalize(1);
        eprintln!(
            "[t3 exits] after L forfeit: crank S {} crank L {} finalize {} {} ; asset {:?}",
            code(&a),
            code(&b),
            code(&f0),
            code(&f1),
            env.asset()
        );
    }
    let rs = env.forfeit(&so, s, 1);
    eprintln!(
        "[t3 exits] S tag43 again -> {} ; asset {:?} ; S {:?}",
        code(&rs),
        env.asset(),
        env.leg(s)
    );
    let dest = env.token_account(so.pubkey());
    let cap = env.leg(s).capital;
    let rw = env.withdraw(&so, s, dest, cap);
    eprintln!(
        "[t3 exits] S withdraw after both forfeits -> {} (token {})",
        code(&rw),
        env.token_amount(dest)
    );
    assert_eq!(
        (after_l.oi_long, after_l.stored_long),
        (0, 0),
        "L's leg is detached by its owner"
    );
    assert!(!env.leg(l).active);
    assert!(
        rw.is_ok(),
        "S withdraws once L has forfeited and a crank cleared S's obligation: {}",
        code(&rw)
    );
    assert_eq!(env.token_amount(dest) as u128, DEPOSIT);

    // (b) admin ResolveMarket.
    let (mut env, lo, l, so, s) = one_sided_residue();
    env.warp(10);
    env.push(0).unwrap();
    let data = env.mdata();
    let asset_generation_frontier = state::read_asset_generation_frontier(&data).unwrap();
    let authority_epoch = state::read_asset_control_sequences(&data, 0)
        .unwrap()
        .authority_epoch;
    let (admin, m) = (env.admin.insecure_clone(), env.market);
    let rr = env.send(
        ProgInstruction::ResolveMarket {
            asset_generation_frontier,
            authority_epoch,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(m, false),
        ],
        &[&admin],
    );
    eprintln!(
        "[t3 exits] admin ResolveMarket -> {} mode {:?}",
        code(&rr),
        env.mode()
    );
    assert!(rr.is_ok(), "admin resolve is available: {}", code(&rr));
    assert_eq!(env.mode(), MarketModeV16::Resolved);
    env.warp(FORCE_CLOSE_DELAY + 1);
    let l_dest = env.token_account(lo.pubkey());
    let s_dest = env.token_account(so.pubkey());
    let rl = env.close_until_paid("t3 exits admin L unsigned", lo.pubkey(), None, l, s, l_dest);
    let rs = env.close_until_paid(
        "t3 exits admin S signed",
        so.pubkey(),
        Some(&so),
        s,
        l,
        s_dest,
    );
    eprintln!(
        "[t3 exits] after admin resolve: L {} paid {} ; S {} paid {}",
        code(&rl),
        env.token_amount(l_dest),
        code(&rs),
        env.token_amount(s_dest)
    );
    assert_eq!(env.token_amount(l_dest) as u128, DEPOSIT);
    assert_eq!(env.token_amount(s_dest) as u128, DEPOSIT);
}

// -------------------------------------------------------------------------------------------
// R6 (v22 launch rebase onto Toly percolator-lean 08abab6): the two-trader stale-oracle wind-down
// payout fixture that public issue percolator-lean #31 asks for, on our wrapper, with exact
// destination token-account deltas.
//
// Alice goes long 1 unit at $30 (counterparty C1); Bob goes short 1 unit at $20 (counterparty C2).
// Separate fills, separate counterparties. Each of the four starts with 100 USDC and holds nothing
// else. The last accepted mark is $35, then the oracle goes stale. No fees, funding, ADL, bad debt or
// haircut: Alice +5, Bob -15, C1 -5, C2 +15, so the four owner-signed exits pay exactly
// 105 / 85 / 95 / 115 USDC (total 400) and the vault ends empty.
//
// Path (every step a real instruction on the LiteSVM-loaded wrapper .so):
//   InitPortfolio + Deposit x4 -> PushAuthMark walk to $30 -> TradeNoCpi (Alice/C1) -> walk to $20
//   -> TradeNoCpi (C2/Bob) -> walk to $35 -> no pushes for STALE_SLOTS -> ResolveStalePermissionless
//   (tag 39, unsigned) -> CloseResolved (tag 30) signed by each owner, paying the owner's own token
//   account, with permissionless cranks between attempts where a close is ProgressOnly.
// Execution assumptions: valid accounts, every transaction included, the mark walk bounded by the
// market's per-slot move cap (100% here).
// -------------------------------------------------------------------------------------------

const USDC: u128 = 1_000_000;

impl Env {
    /// Asset `RA`'s engine mark (`effective_price`).
    fn mark(&self) -> u64 {
        state::read_market(&self.mdata()).unwrap().1.assets[RA as usize].effective_price
    }

    /// Walk asset `RA`'s mark to `target`: each slot, push the oracle target (at most x2 up or /2
    /// down, inside the 100%/slot move cap) and crank every portfolio in `ps` (the keeper's job: the
    /// asset accrues and no loss is left unsettled); asset 0 is kept fresh at PRICE.
    fn walk_mark(&mut self, target: u64, ps: &[Pubkey]) {
        for _ in 0..64 {
            let mark = self.mark();
            if mark == target {
                return;
            }
            let next = if target > mark {
                target.min(mark.saturating_mul(2))
            } else {
                target.max(mark / 2)
            };
            self.warp(1);
            self.push(0).expect("push asset 0");
            self.push_mark(RA, next)
                .unwrap_or_else(|e| panic!("push asset 1 to {next}: {e}"));
            for p in ps {
                let r = self.crank(*p, RA);
                assert!(r.is_ok(), "crank after push {next}: {}", code(&r));
            }
            eprintln!("[r6] push {next}: mark {}", self.mark());
        }
        panic!("mark did not reach {target} (at {})", self.mark());
    }
}

#[test]
fn r6_issue31_two_trader_stale_winddown_exact_payouts() {
    let mut env = Env::new(true);
    let (alice, c1, bob, c2) = (
        Keypair::new(),
        Keypair::new(),
        Keypair::new(),
        Keypair::new(),
    );
    let deposit = 100 * USDC;
    let a = env.portfolio_with(&alice, deposit);
    let k1 = env.portfolio_with(&c1, deposit);
    let b = env.portfolio_with(&bob, deposit);
    let k2 = env.portfolio_with(&c2, deposit);
    let vault0 = env.token_amount(env.vault);
    assert_eq!(vault0 as u128, 4 * deposit, "vault holds the four deposits");

    env.walk_mark(30 * PRICE, &[a, k1, b, k2]);
    env.trade_at((&alice, a), (&c1, k1), Q, 30 * PRICE)
        .expect("Alice long 1 @ $30 vs C1");
    env.walk_mark(20 * PRICE, &[a, k1, b, k2]);
    env.trade_at((&c2, k2), (&bob, b), Q, 20 * PRICE)
        .expect("C2 long 1 @ $20 vs Bob short");
    env.walk_mark(35 * PRICE, &[a, k1, b, k2]);
    let last_mark = state::read_market(&env.mdata()).unwrap().1.assets[RA as usize].effective_price;
    assert_eq!(last_mark, 35 * PRICE, "last accepted mark $35");

    // The oracle goes stale: no more pushes on any asset.
    env.warp(STALE_SLOTS + 1);
    let r = env.stale_resolve();
    eprintln!("[r6] stale resolve -> {}", code(&r));
    r.expect("permissionless stale resolve after maturity");
    assert_eq!(env.mode(), MarketModeV16::Resolved);

    // Owner-signed exits, losers first (their losses fund the winners), each to its own token
    // account. A ProgressOnly close is retried after permissionless cranks.
    let parties: [(&str, &Keypair, Pubkey, Pubkey, u128); 4] = [
        ("Bob", &bob, b, k2, 85 * USDC),
        ("C1", &c1, k1, a, 95 * USDC),
        ("Alice", &alice, a, k1, 105 * USDC),
        ("C2", &c2, k2, b, 115 * USDC),
    ];
    let dests: Vec<Pubkey> = parties
        .iter()
        .map(|(_, owner, ..)| env.token_account(owner.pubkey()))
        .collect();
    for _round in 0..3 {
        for (i, (name, owner, p, other, _)) in parties.iter().enumerate() {
            if env.token_amount(dests[i]) != 0 {
                continue;
            }
            let r = env.close_until_paid(
                &format!("r6 {name}"),
                owner.pubkey(),
                Some(owner),
                *p,
                *other,
                dests[i],
            );
            eprintln!(
                "[r6] {name} close -> {} paid {}",
                code(&r),
                env.token_amount(dests[i])
            );
        }
    }
    let mut total = 0u128;
    for (i, (name, _, p, _, want)) in parties.iter().enumerate() {
        let got = env.token_amount(dests[i]) as u128;
        eprintln!(
            "[r6] {name}: paid {got} (want {want}) leg {:?}",
            env.leg(*p)
        );
        assert_eq!(got, *want, "{name}: exact destination token delta");
        assert!(!env.leg(*p).active, "{name}: account closed");
        total += got;
    }
    assert_eq!(
        total,
        4 * deposit,
        "the four exits sum to the four deposits"
    );
    assert_eq!(env.token_amount(env.vault), 0, "vault fully paid out");
}
