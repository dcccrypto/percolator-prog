//! R2 wrapper pin (v22 launch rebase onto Toly percolator-lean 08abab6, fix #25.2 / issue #34):
//! tag 130 `CloseRecoveryLegAtMark` on a two-asset (cross-margin) portfolio, run on the real
//! wrapper .so in LiteSVM.
//!
//! L is long 10 units on asset 0 and on asset 1 with thin capital (IM = MM = 10%). Asset 1 falls six
//! 5% steps (L's asset-1 loss exceeds its capital) and the market authority shuts it down (asset
//! lifecycle Recovery). Asset 0 rises two 5% steps, so L holds a gain larger than the deficit. Only
//! the counterparties S0 / S1 are cranked: L's legs stay unsettled (owner absent). After tag 130's
//! window a stranger closes L's asset-1 leg.
//! * #25.2 class: the dead leg's shortfall must not be charged to asset 1 (its insurance or its B
//!   index) while L's asset-0 gain covers it. On the engine before percolator#421 the close settled
//!   only the closed leg and booked the shortfall onto asset 1's B index.
//! * #34 class: the clear succeeds in one call with three accounts, with no refresh of L's other leg.
//!
//! Helpers are a trimmed copy of `tests/sync_a29033c_t3_recovery_one_sided_residue.rs` (same Env).
#![allow(dead_code)]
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

const PRICE: u64 = 1_000_000;
const Q: i128 = POS_SCALE as i128;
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
    fn new(margin_bps: u64, move_bps: u64) -> Self {
        let configure_resolve = true;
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
                vec![0u8; state::market_account_len_for_capacity(2).unwrap()],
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
            portfolio_len: state::portfolio_account_len_for_market_slots(2).unwrap(),
        };
        env.svm.warp_to_slot(1);
        env.send(
            ProgInstruction::InitMarket {
                max_portfolio_assets: 2,
                h_min: 0,
                h_max: 10,
                initial_price: PRICE,
                min_nonzero_mm_req: 1,
                min_nonzero_im_req: 2,
                maintenance_margin_bps: margin_bps,
                initial_margin_bps: margin_bps,
                max_trading_fee_bps: 10_000,
                trade_fee_base_bps: 0,
                liquidation_fee_bps: 0,
                liquidation_fee_cap: 0,
                min_liquidation_abs: 0,
                max_price_move_bps_per_slot: move_bps,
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
        // max_portfolio_assets = 2: InitMarket already put slots 0 and 1 in service.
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
    fn push(&mut self, asset: u16, mark_e6: u64) -> Result<u64, String> {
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

    fn portfolio(&mut self, owner: &Keypair, deposit: u128) -> Pubkey {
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
        asset: u16,
        exec_price: u64,
    ) -> Result<u64, String> {
        let (a_id, _, a_ep) = self.identity(la.1);
        let (b_id, _, b_ep) = self.identity(sb.1);
        let market_id = self.market_id(asset);
        let m = self.market;
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_ep,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_ep,
                market_id,
                asset_index: asset,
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

const USDC: u128 = 1_000_000;

impl Env {
    fn mark_of(&self, asset: u16) -> u64 {
        state::read_market(&self.mdata()).unwrap().1.assets[asset as usize].effective_price
    }

    /// One slot: push both assets (asset `a` to `mark_a`, the other unchanged) and crank `ps`.
    fn step(&mut self, marks: [u64; 2], ps: &[Pubkey]) {
        self.warp(1);
        for asset in 0..2u16 {
            if state::read_market(&self.mdata()).unwrap().1.assets[asset as usize].lifecycle
                == AssetLifecycleV16::Recovery
            {
                continue;
            }
            self.push(asset, marks[asset as usize])
                .unwrap_or_else(|e| panic!("push asset {asset}: {}", code(&Err(e))));
        }
        for p in ps {
            for asset in 0..2u16 {
                let r = self.crank(*p, asset);
                // NonProgress (22): nothing left to do for this account in this slot.
                assert!(
                    r.is_ok() || code(&r).contains("Custom(22)"),
                    "crank {p} hint {asset}: {}",
                    code(&r)
                );
            }
        }
    }

    /// (engine `slot_last`, engine staged `raw_oracle_target_price`) of `asset`.
    fn accrual_of(&self, asset: u16) -> (u64, u64) {
        let a = state::read_market(&self.mdata()).unwrap().1.assets[asset as usize];
        (a.slot_last, a.raw_oracle_target_price)
    }

    /// INV-045 setup: crank `asset` through `p` until its accrual reaches the clock (bounded; each
    /// crank call accrues at most `max_accrual_dt_slots` = 1). A changed push needs the asset at
    /// most one window behind, so the per-slot steps start from an asset that is current.
    fn crank_to_clock(&mut self, p: Pubkey, asset: u16) {
        for _ in 0..8 {
            if self.accrual_of(asset).0 >= self.slot() {
                return;
            }
            let r = self.crank(p, asset);
            assert!(
                r.is_ok() || code(&r).contains("Custom(22)"),
                "crank_to_clock {p} asset {asset}: {}",
                code(&r)
            );
        }
        assert!(
            self.accrual_of(asset).0 >= self.slot(),
            "asset {asset} not at the clock: {:?} vs slot {}",
            self.accrual_of(asset),
            self.slot()
        );
    }

    fn tag130_on(&mut self, p: Pubkey, asset: u16) -> Result<u64, String> {
        let cranker = Keypair::new();
        let now_slot = self.slot();
        let m = self.market;
        self.send(
            ProgInstruction::CloseRecoveryLegAtMark {
                asset_index: asset,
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

    /// (asset-1 B long, B short, group insurance).
    fn asset1_charge(&self) -> (u128, u128, u128) {
        let (_, g) = state::read_market(&self.mdata()).unwrap();
        let a = g.assets[RA as usize];
        (a.b_long_num, a.b_short_num, g.insurance)
    }

    fn has_leg_on(&self, p: Pubkey, asset: u16) -> bool {
        state::read_portfolio(&self.svm.get_account(&p).unwrap().data)
            .unwrap()
            .legs
            .iter()
            .any(|l| l.active && l.asset_index == asset as u32 && l.basis_pos_q != 0)
    }
}

/// `owner_forfeit`: the owner's tag 43 instead of a stranger's tag 130 (council percolator421 HIGH:
/// the forfeit must also settle the other leg first; RED on engine 16529944).
fn stale_gain_covers_dead_leg_shortfall(owner_forfeit: bool) {
    // IM = MM = 10%, 5%/slot move cap (the engine envelope needs MM >= one slot's move).
    let mut env = Env::new(1_000, 500);
    let (lo, s0o, s1o) = (Keypair::new(), Keypair::new(), Keypair::new());
    let l = env.portfolio(&lo, 2_200_000); // 2.2 USDC: just above IM for 10 + 10 units at $1
    let s0 = env.portfolio(&s0o, 1_000 * USDC);
    let s1 = env.portfolio(&s1o, 1_000 * USDC);
    env.step([PRICE, PRICE], &[]);
    env.trade((&lo, l), (&s0o, s0), 10 * Q, 0, PRICE)
        .expect("L long 10 on asset 0 vs S0");
    env.trade((&lo, l), (&s1o, s1), 10 * Q, RA, PRICE)
        .expect("L long 10 on asset 1 vs S1");
    // INV-045 setup: both assets accrued to the clock (prices unchanged) before the first changed
    // push, so each one-slot step below pushes at most one window behind.
    env.crank_to_clock(s0, 0);
    env.crank_to_clock(s1, RA);

    // Asset 0 up two 5% steps (L gains ~1.025 USDC), asset 1 down six 5% steps (L loses ~2.65 USDC
    // on 2.2 capital). Only the counterparties are cranked.
    let (mut p0, mut p1) = (PRICE, PRICE);
    for i in 0..6 {
        if i < 2 {
            p0 += p0 / 20;
        }
        p1 -= p1 / 20;
        env.step([p0, p1], &[s0, s1]);
    }
    assert_eq!((env.mark_of(0), env.mark_of(RA)), (p0, p1), "marks applied");

    let r = env.shutdown();
    eprintln!("[r2w] admin SHUTDOWN asset 1 -> {}", code(&r));
    r.expect("shutdown asset 1");
    // Keep asset 0 fresh (S0 cranked, L not) through tag 130's window (max(delay, 10) slots).
    for _ in 0..12 {
        env.step([p0, p1], &[s0]);
    }

    let before = env.asset1_charge();
    let r = if owner_forfeit {
        env.forfeit(&lo, l, 1_000_000_000_000)
    } else {
        env.tag130_on(l, RA)
    };
    eprintln!(
        "[r2w] owner_forfeit={owner_forfeit} L asset 1 -> {}",
        code(&r)
    );
    // #34 class: one call, three accounts, no refresh of L's asset-0 leg.
    r.expect("the exit clears the dead leg next to an open, unrefreshed leg");
    assert!(!env.has_leg_on(l, RA), "L's asset-1 leg closed");
    assert!(env.has_leg_on(l, 0), "L's asset-0 leg stays open");
    let after = env.asset1_charge();
    eprintln!("[r2w] asset-1 (B long, B short, insurance) {before:?} -> {after:?}");
    // #25.2 class: L's asset-0 gain covers the deficit, so asset 1 is charged nothing.
    assert_eq!(
        after, before,
        "asset 1's B index / insurance charged while L's asset-0 gain covers the deficit"
    );
    let p = state::read_portfolio(&env.svm.get_account(&l).unwrap().data).unwrap();
    eprintln!("[r2w] L after: capital {} pnl {}", p.capital, p.pnl);
    assert!(p.pnl >= 0, "no deficit left on L: pnl {}", p.pnl);
}

#[test]
fn r2_wrapper_tag130_stale_gain_on_other_asset_covers_dead_leg_shortfall() {
    stale_gain_covers_dead_leg_shortfall(false);
}

#[test]
fn r2_wrapper_tag43_stale_gain_on_other_asset_covers_dead_leg_shortfall() {
    stale_gain_covers_dead_leg_shortfall(true);
}

/// RC7 note 2 (council rc-eng421-r2 finding 2): an other-asset price move that no crank has
/// accrued yet. Asset 0 rises one 5% step (cranked) and asset 1 falls seven (L's capital and the
/// accrued asset-0 gain do not cover the asset-1 loss). In the exit's slot the oracle pushes asset 0
/// up one more 5% step and nobody cranks it. With that step accrued, L's gain covers the deficit
/// (the honest keeper order: crank asset 0, then exit). The exit must accrue every held asset
/// itself, so asset 1 is charged nothing; before the fix it settled the stale asset-0 gain and
/// booked the gap on asset 1.
fn unaccrued_other_asset_move(owner_forfeit: bool) {
    let mut env = Env::new(1_000, 500);
    let (lo, s0o, s1o) = (Keypair::new(), Keypair::new(), Keypair::new());
    let l = env.portfolio(&lo, 2_200_000);
    let s0 = env.portfolio(&s0o, 1_000 * USDC);
    let s1 = env.portfolio(&s1o, 1_000 * USDC);
    env.step([PRICE, PRICE], &[]);
    env.trade((&lo, l), (&s0o, s0), 10 * Q, 0, PRICE)
        .expect("L long 10 on asset 0 vs S0");
    env.trade((&lo, l), (&s1o, s1), 10 * Q, RA, PRICE)
        .expect("L long 10 on asset 1 vs S1");
    // INV-045 setup: both assets accrued to the clock (prices unchanged) before the first changed
    // push, so each one-slot step below pushes at most one window behind.
    env.crank_to_clock(s0, 0);
    env.crank_to_clock(s1, RA);
    let (mut p0, mut p1) = (PRICE, PRICE);
    for i in 0..7 {
        if i < 1 {
            p0 += p0 / 20;
        }
        p1 -= p1 / 20;
        env.step([p0, p1], &[s0, s1]);
    }
    env.shutdown().expect("shutdown asset 1");
    for _ in 0..12 {
        env.step([p0, p1], &[s0]);
    }
    // The exit's slot: asset 0 pushed up 5%, not cranked.
    env.warp(1);
    let p0_new = p0 + p0 / 20;
    // INV-045: the push is one window behind (S0 cranked asset 0 in the previous slot).
    assert_eq!(env.accrual_of(0).0 + 1, env.slot(), "asset 0 one slot behind at the push");
    env.push(0, p0_new)
        .unwrap_or_else(|e| panic!("push asset 0: {}", code(&Err(e))));
    assert_eq!(env.mark_of(0), p0, "the push alone does not accrue asset 0");

    let before = env.asset1_charge();
    let r = if owner_forfeit {
        env.forfeit(&lo, l, 1_000_000_000_000)
    } else {
        env.tag130_on(l, RA)
    };
    eprintln!(
        "[r2w-unaccrued] owner_forfeit={owner_forfeit} L asset 1 -> {}",
        code(&r)
    );
    r.expect("the exit clears the dead leg in one call");
    assert!(!env.has_leg_on(l, RA), "L's asset-1 leg closed");
    assert!(env.has_leg_on(l, 0), "L's asset-0 leg stays open");
    let after = env.asset1_charge();
    eprintln!("[r2w-unaccrued] asset-1 (B long, B short, insurance) {before:?} -> {after:?}");
    let p = state::read_portfolio(&env.svm.get_account(&l).unwrap().data).unwrap();
    eprintln!(
        "[r2w-unaccrued] L after: capital {} pnl {}",
        p.capital, p.pnl
    );
    assert_eq!(
        after, before,
        "an unaccrued asset-0 move let the dead leg's shortfall land on asset 1"
    );
    assert!(p.pnl >= 0, "no deficit left on L: pnl {}", p.pnl);
    assert_eq!(
        env.mark_of(0),
        p0_new,
        "the exit accrued asset 0 to the pushed mark"
    );
}

#[test]
fn r2_wrapper_tag130_accrues_other_held_asset_before_the_exit() {
    unaccrued_other_asset_move(false);
}

#[test]
fn r2_wrapper_tag43_accrues_other_held_asset_before_the_exit() {
    unaccrued_other_asset_move(true);
}

/// RC15-3 (council rc-eng421-r3c finding 3, "drops caught_up"): asset 0 is pushed up three 5%
/// steps in one go (`max_accrual_dt_slots = 1`, so one accrual pass moves it one capped step) and
/// nobody cranks it for three slots. The exit must catch the other held asset all the way up
/// (bounded passes), not stop after one pass. RED on 8a87e45d (one pass: mark 1.05x, not 1.157x).
fn multi_slot_gap(owner_forfeit: bool) {
    let mut env = Env::new(1_000, 500);
    let (lo, s0o, s1o) = (Keypair::new(), Keypair::new(), Keypair::new());
    let l = env.portfolio(&lo, 2_200_000);
    let s0 = env.portfolio(&s0o, 1_000 * USDC);
    let s1 = env.portfolio(&s1o, 1_000 * USDC);
    env.step([PRICE, PRICE], &[]);
    env.trade((&lo, l), (&s0o, s0), 10 * Q, 0, PRICE)
        .expect("L long 10 on asset 0 vs S0");
    env.trade((&lo, l), (&s1o, s1), 10 * Q, RA, PRICE)
        .expect("L long 10 on asset 1 vs S1");
    // INV-045 setup: both assets accrued to the clock (prices unchanged) before the first changed
    // push, so each one-slot step below pushes at most one window behind.
    env.crank_to_clock(s0, 0);
    env.crank_to_clock(s1, RA);
    let (p0, mut p1) = (PRICE, PRICE);
    for _ in 0..7 {
        p1 -= p1 / 20;
        env.step([p0, p1], &[s0, s1]);
    }
    env.shutdown().expect("shutdown asset 1");
    for _ in 0..12 {
        env.step([p0, p1], &[s0]);
    }
    // Three slots without a crank; asset 0's pushed mark is three capped steps away.
    let target = p0 + p0 / 20 + (p0 + p0 / 20) / 20 + (p0 + p0 / 20 + (p0 + p0 / 20) / 20) / 20;
    // INV-045 setup: a changed push needs asset 0 at most one window behind, and a crank more than
    // one window behind holds a changed target back. So the mark is pushed while asset 0 is at the
    // clock (the last step cranked it) and a crank in the same slot (dt = 0) stages it in the
    // engine without moving the price; then three slots pass with no crank.
    env.crank_to_clock(s0, 0);
    env.push(0, target)
        .unwrap_or_else(|e| panic!("push asset 0: {}", code(&Err(e))));
    assert_eq!(env.mark_of(0), p0, "the push alone does not accrue asset 0");
    let r = env.crank(s0, 0);
    assert!(r.is_ok(), "same-slot staging crank: {}", code(&r));
    assert_eq!(
        env.accrual_of(0),
        (env.slot(), target),
        "asset 0 at the clock with the pushed target staged"
    );
    assert_eq!(env.mark_of(0), p0, "the staging crank (dt = 0) does not move asset 0");
    env.warp(3);
    let r = if owner_forfeit {
        env.forfeit(&lo, l, 1_000_000_000_000)
    } else {
        env.tag130_on(l, RA)
    };
    eprintln!(
        "[r4-gap] owner_forfeit={owner_forfeit} exit -> {} mark0 {} target {target}",
        code(&r),
        env.mark_of(0)
    );
    let cu = r.expect("the exit clears the dead leg in one call");
    eprintln!("[r4-cu] multi_slot_gap owner_forfeit={owner_forfeit} CU={cu}");
    assert_eq!(
        env.mark_of(0),
        target,
        "the exit caught asset 0 all the way up to the pushed mark"
    );
}

#[test]
fn r4_wrapper_tag130_catches_other_asset_up_over_a_multi_slot_gap() {
    multi_slot_gap(false);
}

#[test]
fn r4_wrapper_tag43_catches_other_asset_up_over_a_multi_slot_gap() {
    multi_slot_gap(true);
}

/// RC15-3 ("never refuses"): fault injection. Asset 0's oracle profile is given an EWMA/auth mark
/// of 0 (its crank target then fails `OracleInvalid`), so its accrual errors. The exit must skip
/// that asset (its bytes unchanged) and still clear the dead leg. RED on 8a87e45d (the accrual
/// error was propagated and the exit refused).
fn accrual_error_is_skipped(owner_forfeit: bool) {
    let mut env = Env::new(1_000, 500);
    let (lo, s0o, s1o) = (Keypair::new(), Keypair::new(), Keypair::new());
    let l = env.portfolio(&lo, 1_000 * USDC);
    let s0 = env.portfolio(&s0o, 1_000 * USDC);
    let s1 = env.portfolio(&s1o, 1_000 * USDC);
    env.step([PRICE, PRICE], &[]);
    env.trade((&lo, l), (&s0o, s0), 10 * Q, 0, PRICE)
        .expect("L long 10 on asset 0 vs S0");
    env.trade((&lo, l), (&s1o, s1), 10 * Q, RA, PRICE)
        .expect("L long 10 on asset 1 vs S1");
    env.shutdown().expect("shutdown asset 1");
    for _ in 0..12 {
        env.step([PRICE, PRICE], &[s0]);
    }
    env.warp(1); // asset 0 now needs an accrual
    let mut data = env.mdata();
    let orig = state::read_asset_oracle_profile(&data, 0).unwrap();
    let mut profile = orig;
    profile.mark_ewma_e6 = 0;
    // raw bytes (the state writer validates the profile; this is a deliberate fault)
    let ob = bytemuck::bytes_of(&orig);
    let at = data
        .windows(ob.len())
        .position(|w| w == ob)
        .expect("asset 0 profile bytes");
    data[at..at + ob.len()].copy_from_slice(bytemuck::bytes_of(&profile));
    let mut acct = env.svm.get_account(&env.market).unwrap();
    acct.data = data;
    env.svm.set_account(env.market, acct).unwrap();
    let asset0_before = state::read_market(&env.mdata()).unwrap().1.assets[0];
    let r = if owner_forfeit {
        env.forfeit(&lo, l, 1_000_000_000_000)
    } else {
        env.tag130_on(l, RA)
    };
    eprintln!("[r4-skip] owner_forfeit={owner_forfeit} exit -> {}", code(&r));
    r.expect("an accrual error on another asset never refuses the exit");
    assert!(!env.has_leg_on(l, RA), "L's asset-1 leg closed");
    let asset0_after = state::read_market(&env.mdata()).unwrap().1.assets[0];
    assert_eq!(
        format!("{asset0_after:?}"),
        format!("{asset0_before:?}"),
        "the failed accrual left asset 0 exactly as it was"
    );
}

#[test]
fn r4_wrapper_tag130_accrual_error_on_other_asset_is_skipped() {
    accrual_error_is_skipped(false);
}

#[test]
fn r4_wrapper_tag43_accrual_error_on_other_asset_is_skipped() {
    accrual_error_is_skipped(true);
}

/// RC25-1/4 (council rc-eng421-fc, attacker veto): the r2 shape (L long on assets 0 and 1, asset 1
/// dead with a loss beyond L's capital, asset 0 holding an unsettled gain), then the market is
/// stale-resolved. Tag 43 on the dead leg is refused with Custom 164
/// (`ResolvedForfeitOtherLegsOpen`) and changes nothing: before RC25 it forfeited the dead leg
/// alone and asset 1's insurance / short side paid the shortfall while CloseResolved paid L's
/// asset-0 gain in full. CloseResolved (tag 30) stays the exit: it closes L's portfolio.
#[test]
fn r7_wrapper_tag43_resolved_with_other_leg_refused_164() {
    let mut env = Env::new(1_000, 500);
    let (lo, s0o, s1o) = (Keypair::new(), Keypair::new(), Keypair::new());
    let l = env.portfolio(&lo, 2_200_000);
    let s0 = env.portfolio(&s0o, 1_000 * USDC);
    let s1 = env.portfolio(&s1o, 1_000 * USDC);
    env.step([PRICE, PRICE], &[]);
    env.trade((&lo, l), (&s0o, s0), 10 * Q, 0, PRICE)
        .expect("L long 10 on asset 0 vs S0");
    env.trade((&lo, l), (&s1o, s1), 10 * Q, RA, PRICE)
        .expect("L long 10 on asset 1 vs S1");
    // INV-045 setup: both assets accrued to the clock (prices unchanged) before the first changed
    // push, so each one-slot step below pushes at most one window behind.
    env.crank_to_clock(s0, 0);
    env.crank_to_clock(s1, RA);
    let (mut p0, mut p1) = (PRICE, PRICE);
    for i in 0..6 {
        if i < 2 {
            p0 += p0 / 20;
        }
        p1 -= p1 / 20;
        env.step([p0, p1], &[s0, s1]);
    }
    env.shutdown().expect("shutdown asset 1");
    env.warp(STALE_SLOTS + 1);
    let r = env.stale_resolve();
    eprintln!("[r7] stale resolve -> {}", code(&r));
    r.expect("stale resolve");
    assert_eq!(env.mode(), MarketModeV16::Resolved, "market Resolved");
    assert!(env.has_leg_on(l, 0) && env.has_leg_on(l, RA), "L holds both legs");

    let (m0, p0d) = (env.mdata(), env.svm.get_account(&l).unwrap().data);
    let r = env.forfeit(&lo, l, 1_000_000_000_000);
    eprintln!("[r7] tag 43 in Resolved with another leg -> {}", code(&r));
    assert!(
        code(&r).contains("Custom(164)"),
        "tag 43 in Resolved with another open leg must be refused with 164, got {}",
        code(&r)
    );
    assert_eq!(env.mdata(), m0, "refused tag 43 changed the market");
    assert_eq!(
        env.svm.get_account(&l).unwrap().data,
        p0d,
        "refused tag 43 changed L"
    );

    // CloseResolved is the exit: it settles both legs together and closes L.
    let dest = env.token_account(lo.pubkey());
    let r = env.close_until_paid("r7", lo.pubkey(), Some(&lo), l, s1, dest);
    eprintln!(
        "[r7] CloseResolved -> {} paid {} legs (0: {}, 1: {})",
        code(&r),
        env.token_amount(dest),
        env.has_leg_on(l, 0),
        env.has_leg_on(l, RA)
    );
    r.expect("CloseResolved");
    assert!(
        !env.has_leg_on(l, 0) && !env.has_leg_on(l, RA),
        "CloseResolved settled both legs"
    );
}
