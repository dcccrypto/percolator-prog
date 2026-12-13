//! gaudit-1213 cover-C-1 / order-C-3: stake `AdminCloseSlab` (stake tag 30) must forward the wrapper
//! CloseSlab account tail.
//!
//! The wrapper's CloseSlab (tag 13) needs more than the fixed 7 accounts on two kinds of market:
//!   * Part A: a `devnet,beta-gate` build pops `["beta_market", market]` off the END of the list
//!     (`beta_gate_pre`, CloseSlab class) and refuses with 145 when it is missing;
//!   * Part B: every aux PDA asset 0's `AuxRentMarker` records (here a CreatorFeePayee, tag 125) must
//!     be passed after `[6]`, or CloseSlab refuses with 137 (`CloseSlabAuxRentOpen`).
//! Stake 08ed28db's `AdminCloseSlab` forwarded a fixed 7-account CPI, so on a stake-backed market
//! (marketauth = pool PDA, no other way to sign tag 13) both refusals were permanent. Stake #356
//! forwards `accounts[10..]` unchanged. These tests run the real stake `.so` that CI mounts
//! (`../percolator-stake`, pinned by `STAKE_CI_SIBLING`) against both wrapper builds.
//! RED on stake 08ed28db (A: Custom(145), B: Custom(137)); GREEN on the #356-bearing pin.
#![cfg(not(kani))]

mod common;

use common::*;
use litesvm::LiteSVM;
use percolator_prog::{beta_gate_v22 as bg, ix::Instruction as ProgInstruction, state};
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::TransactionError,
};
use spl_token::state::{Account as TokenAccount, Mint};
use std::path::PathBuf;

const W_CLOSE_SLAB_AUX_RENT_OPEN: u32 = 137;
const W_BETA_GATE_INVALID: u32 = 145;
const STAKE_RISK_MODE_FEE_ONLY: u8 = 2;

fn beta_gate_so() -> PathBuf {
    if let Some(p) = std::env::var_os("BETA_GATE_SO") {
        return PathBuf::from(p);
    }
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/deploy/percolator_prog_beta_gate.so");
    assert!(p.exists(), "beta-gate BPF missing at {p:?}: cargo build-sbf --features devnet,beta-gate and copy it there");
    p
}

fn canonical_vault_ata(owner: &Pubkey, mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[owner.as_ref(), spl_token::ID.as_ref(), mint.as_ref()], &ATA_PROGRAM).0
}

fn acct(data: Vec<u8>, owner: Pubkey) -> Account {
    Account { lamports: 1_000_000_000, data, owner, executable: false, rent_epoch: 0 }
}

struct World {
    svm: LiteSVM,
    payer: Keypair,
    admin: Keypair,
    market: Pubkey,
    mint: Pubkey,
    vault: Pubkey,
    vault_authority: Pubkey,
    pool: Pubkey,
    stake_vault: Pubkey,
    /// beta-gate only: (gate, creator record, market record, bond treasury).
    beta: Option<(Pubkey, Pubkey, Pubkey, Pubkey)>,
}

impl World {
    /// The wrapper `.so` at the mainnet id (the stake InitPool allow-list), the stake `.so` at the
    /// wrapper's pinned STAKE_PROGRAM_ID, a single-asset market created by `admin`. On beta-gate the
    /// gate and launch rules are initialised first and InitMarket carries the launch suffix.
    fn new(wrapper_so: PathBuf, beta: bool) -> Self {
        let mut svm = LiteSVM::new().with_spl_programs();
        svm.add_program(PERCOLATOR_MAINNET, &std::fs::read(&wrapper_so).expect("read wrapper .so"));
        svm.add_program(STAKE_ID, &std::fs::read(stake_so_path()).expect("read stake .so"));
        let pid = PERCOLATOR_MAINNET;
        let payer = Keypair::new();
        let admin = Keypair::new();
        let ua = Keypair::new();
        for k in [&payer, &admin, &ua] {
            svm.airdrop(&k.pubkey(), 100_000_000_000).unwrap();
        }
        let market_kp = Keypair::new();
        let market = market_kp.pubkey();
        let mint = Pubkey::new_unique();
        let vault_authority = Pubkey::find_program_address(&[b"vault", market.as_ref()], &pid).0;
        let vault = canonical_vault_ata(&vault_authority, &mint);
        svm.set_account(mint, acct(make_mint_data(), spl_token::ID)).unwrap();
        svm.set_account(vault, acct(make_token_data(mint, vault_authority, 0), spl_token::ID)).unwrap();
        svm.set_account(market, acct(vec![0u8; state::market_account_len_for_capacity(1).unwrap()], pid)).unwrap();

        let mut beta_keys = None;
        let mut suffix = vec![];
        if beta {
            let (program_data, _) =
                Pubkey::find_program_address(&[pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::id());
            let mut pd = vec![0u8; 45];
            pd[0..4].copy_from_slice(&3u32.to_le_bytes());
            pd[12] = 1;
            pd[13..45].copy_from_slice(ua.pubkey().as_ref());
            svm.set_account(program_data, acct(pd, solana_sdk::bpf_loader_upgradeable::id())).unwrap();
            let gate = Pubkey::find_program_address(&[bg::GATE_SEED], &pid).0;
            let creator_rec = Pubkey::find_program_address(&[bg::CREATOR_SEED, admin.pubkey().as_ref()], &pid).0;
            let market_rec = Pubkey::find_program_address(&[bg::MARKET_SEED, market.as_ref()], &pid).0;
            let treasury = Pubkey::new_unique();
            svm.airdrop(&treasury, 1_000_000_000).unwrap();
            let init = ProgInstruction::BetaGate {
                op: bg::OP_INIT,
                admin: ua.pubkey().to_bytes(),
                allowlist_authority: ua.pubkey().to_bytes(),
                guardian: ua.pubkey().to_bytes(),
                flags: 0,
                market_tvl_cap_atoms: 100_000_000_000,
                default_wallet_cap_atoms: 10_000_000_000,
                max_open_oracle_age_slots: 0,
            };
            send_ixs(
                &mut svm,
                &payer,
                vec![Instruction {
                    program_id: pid,
                    accounts: vec![
                        AccountMeta::new(ua.pubkey(), true),
                        AccountMeta::new_readonly(program_data, false),
                        AccountMeta::new(gate, false),
                        AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
                    ],
                    data: init.encode(),
                }],
                &[&ua],
            )
            .expect("BetaGate OP_INIT");
            let mut mints = [[0u8; 32]; bg::MAX_COLLATERAL_MINTS];
            mints[0] = mint.to_bytes();
            let rules = bg::LaunchRules {
                collateral_decimals: 0,
                mark_pusher: ua.pubkey().to_bytes(),
                collateral_mint_count: 1,
                collateral_mints: mints,
                bond_treasury: treasury.to_bytes(),
                ..bg::LaunchRules::default()
            };
            send_ixs(
                &mut svm,
                &payer,
                vec![Instruction {
                    program_id: pid,
                    accounts: vec![AccountMeta::new_readonly(ua.pubkey(), true), AccountMeta::new(gate, false)],
                    data: ProgInstruction::BetaGateSetLaunch { rules: Box::new(rules) }.encode(),
                }],
                &[&ua],
            )
            .expect("BetaGate OP_SET_LAUNCH");
            suffix = vec![
                AccountMeta::new(gate, false),
                AccountMeta::new(creator_rec, false),
                AccountMeta::new(market_rec, false),
                AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
            ];
            beta_keys = Some((gate, creator_rec, market_rec, treasury));
        }
        let init = ProgInstruction::InitMarket {
            max_portfolio_assets: 1,
            h_min: 0,
            h_max: 10,
            initial_price: 1_000_000,
            min_nonzero_mm_req: 1,
            min_nonzero_im_req: 2,
            maintenance_margin_bps: 500,
            initial_margin_bps: 1_000,
            max_trading_fee_bps: bg::BUILD_MAX_TRADING_FEE_BPS,
            trade_fee_base_bps: 0,
            liquidation_fee_bps: 0,
            liquidation_fee_cap: 0,
            min_liquidation_abs: 0,
            max_price_move_bps_per_slot: 4,
            max_accrual_dt_slots: 1,
            max_abs_funding_e9_per_slot: 0,
            min_funding_lifetime_slots: 1,
            max_account_b_settlement_chunks: 1,
            max_bankrupt_close_chunks: 1,
            max_bankrupt_close_lifetime_slots: 100,
            maintenance_fee_per_slot: 0,
        };
        let mut accounts = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market, true),
            AccountMeta::new_readonly(mint, false),
        ];
        accounts.extend(suffix);
        send_ixs(
            &mut svm,
            &payer,
            vec![Instruction { program_id: pid, accounts, data: init.encode() }],
            &[&admin, &market_kp],
        )
        .expect("InitMarket");
        let pool = Pubkey::find_program_address(&[b"stake_pool", market.as_ref()], &STAKE_ID).0;
        World {
            svm,
            payer,
            admin,
            market,
            mint,
            vault,
            vault_authority,
            pool,
            stake_vault: Pubkey::new_unique(),
            beta: beta_keys,
        }
    }

    /// Wrapper tag 125 by the creator (asset_admin), before InitPool: records a CreatorFeePayee.
    fn set_creator_fee_payee(&mut self) -> Pubkey {
        let pid = PERCOLATOR_MAINNET;
        let cfp = Pubkey::find_program_address(
            &[percolator_prog::creator_fee_payee_v22::CREATOR_FEE_PAYEE_SEED, self.market.as_ref(), &0u16.to_le_bytes()],
            &pid,
        )
        .0;
        let data = self.svm.get_account(&self.market).unwrap().data;
        let market_id = state::read_asset_lifecycle_generation_preflight(&data, 0, false).unwrap().0;
        let authority_epoch = state::read_asset_control_sequences(&data, 0).unwrap().authority_epoch;
        let admin = self.admin.insecure_clone();
        send_ixs(
            &mut self.svm,
            &self.payer,
            vec![Instruction {
                program_id: pid,
                accounts: vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(self.market, false),
                    AccountMeta::new(cfp, false),
                    AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
                ],
                data: ProgInstruction::SetCreatorFeePayee {
                    asset_index: 0,
                    market_id,
                    payee: Pubkey::new_unique().to_bytes(),
                    authority_epoch,
                }
                .encode(),
            }],
            &[&admin],
        )
        .expect("SetCreatorFeePayee (tag 125)");
        cfp
    }

    /// Stake InitPool (FEE_ONLY): marketauth -> pool PDA.
    fn init_pool(&mut self) {
        let vault_auth = Pubkey::find_program_address(&[b"vault_auth", self.pool.as_ref()], &STAKE_ID).0;
        let lp_mint = Pubkey::new_unique();
        self.svm.set_account(lp_mint, acct(vec![0u8; Mint::LEN], spl_token::ID)).unwrap();
        self.svm.set_account(self.stake_vault, acct(vec![0u8; TokenAccount::LEN], spl_token::ID)).unwrap();
        let mut data = vec![0u8];
        data.extend_from_slice(&1_000u64.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        data.push(STAKE_RISK_MODE_FEE_ONLY);
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        let admin = self.admin.insecure_clone();
        send_ixs(
            &mut self.svm,
            &self.payer,
            vec![Instruction {
                program_id: STAKE_ID,
                accounts: vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(self.market, false),
                    AccountMeta::new(self.pool, false),
                    AccountMeta::new(lp_mint, false),
                    AccountMeta::new(self.stake_vault, false),
                    AccountMeta::new_readonly(vault_auth, false),
                    AccountMeta::new_readonly(self.mint, false),
                    AccountMeta::new_readonly(PERCOLATOR_MAINNET, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                    AccountMeta::new_readonly(solana_sdk::sysvar::rent::ID, false),
                ],
                data,
            }],
            &[&admin],
        )
        .expect("stake InitPool");
        let cfg = state::read_market(&self.svm.get_account(&self.market).unwrap().data).unwrap().0;
        assert_eq!(cfg.marketauth, self.pool.to_bytes(), "InitPool handed marketauth to the pool");
    }

    /// Stake tag 24 AdminResolveMarket (the pool PDA signs wrapper ResolveMarket).
    fn admin_resolve(&mut self) {
        let admin = self.admin.insecure_clone();
        send_ixs(
            &mut self.svm,
            &self.payer,
            vec![Instruction {
                program_id: STAKE_ID,
                accounts: vec![
                    AccountMeta::new_readonly(admin.pubkey(), true),
                    AccountMeta::new(self.pool, false),
                    AccountMeta::new(self.market, false),
                    AccountMeta::new_readonly(PERCOLATOR_MAINNET, false),
                ],
                data: vec![24u8],
            }],
            &[&admin],
        )
        .expect("stake AdminResolveMarket");
    }

    /// Wrapper tag 127 op 6 (permissionless on a terminal market): settles the bond, frees the slot.
    fn beta_release(&mut self) {
        let (gate, creator_rec, market_rec, treasury) = self.beta.expect("beta-gate world");
        send_ixs(
            &mut self.svm,
            &self.payer,
            vec![Instruction {
                program_id: PERCOLATOR_MAINNET,
                accounts: vec![
                    AccountMeta::new(gate, false),
                    AccountMeta::new_readonly(self.market, false),
                    AccountMeta::new(market_rec, false),
                    AccountMeta::new(creator_rec, false),
                    AccountMeta::new(self.admin.pubkey(), false),
                    AccountMeta::new(treasury, false),
                ],
                data: ProgInstruction::BetaGateRelease.encode(),
            }],
            &[],
        )
        .expect("BetaGateRelease");
    }

    /// Stake tag 30 AdminCloseSlab: the 10-account ABI plus `tail` (forwarded to wrapper CloseSlab
    /// after its `[6]` by a #356-bearing stake).
    fn admin_close_slab(&mut self, tail: &[AccountMeta]) -> Result<(), TransactionError> {
        let pool_dest = Pubkey::new_unique();
        self.svm.set_account(pool_dest, acct(make_token_data(self.mint, self.pool, 0), spl_token::ID)).unwrap();
        let admin = self.admin.insecure_clone();
        let mut accounts = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(self.pool, false),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.vault, false),
            AccountMeta::new_readonly(self.vault_authority, false),
            AccountMeta::new(pool_dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.mint, false),
            AccountMeta::new(self.stake_vault, false),
            AccountMeta::new_readonly(PERCOLATOR_MAINNET, false),
        ];
        accounts.extend_from_slice(tail);
        send_ixs(&mut self.svm, &self.payer, vec![Instruction { program_id: STAKE_ID, accounts, data: vec![30u8] }], &[&admin])
    }

    fn closed(&self) -> bool {
        self.svm.get_account(&self.market).map_or(true, |a| a.data.len() <= percolator_prog::constants::HEADER_LEN)
    }
}

/// Part A: on the `devnet,beta-gate` wrapper a stake-backed market closes through stake tag 30 only
/// when `["beta_market", market]` is the LAST account; without it the wrapper refuses (145).
#[test]
fn stakepin_c1_part_a_beta_gate_admin_close_slab_needs_beta_market_last() {
    let mut w = World::new(beta_gate_so(), true);
    w.init_pool();
    w.admin_resolve();
    w.beta_release();
    let market_rec = w.beta.unwrap().2;

    let r = w.admin_close_slab(&[]);
    assert_custom(r, W_BETA_GATE_INVALID, "beta-gate CloseSlab with no beta_market record");
    assert!(!w.closed());

    w.admin_close_slab(&[AccountMeta::new_readonly(market_rec, false)])
        .expect("stake tag 30 with beta_market last closes the beta-gate market (RED on stake 08ed28db: 145)");
    assert!(w.closed(), "market tombstoned");
}

/// Part B: a stake-backed market with a CreatorFeePayee (tag 125) closes through stake tag 30 only
/// when the payee PDA is forwarded; without it the wrapper refuses (137).
#[test]
fn stakepin_c1_part_b_admin_close_slab_forwards_aux_tail() {
    let so = wrapper_so_path();
    let mut w = World::new(so, false);
    let cfp = w.set_creator_fee_payee();
    w.init_pool();
    w.admin_resolve();

    let r = w.admin_close_slab(&[]);
    assert_custom(r, W_CLOSE_SLAB_AUX_RENT_OPEN, "CloseSlab with the recorded CreatorFeePayee missing");
    assert!(!w.closed());

    let payee_rent = w.svm.get_account(&cfp).unwrap().lamports;
    assert!(payee_rent > 0);
    w.admin_close_slab(&[AccountMeta::new(cfp, false)])
        .expect("stake tag 30 forwarding the payee PDA closes the market (RED on stake 08ed28db: 137)");
    assert!(w.closed(), "market tombstoned");
    assert_eq!(w.svm.get_account(&cfp).map_or(0, |a| a.lamports), 0, "payee PDA drained");
}

/// Part A + B together on beta-gate: aux PDAs after `[6]`, `beta_market` last.
#[test]
fn stakepin_c1_beta_gate_aux_tail_then_beta_market_last() {
    let mut w = World::new(beta_gate_so(), true);
    let cfp = w.set_creator_fee_payee();
    w.init_pool();
    w.admin_resolve();
    w.beta_release();
    let market_rec = w.beta.unwrap().2;
    let r = w.admin_close_slab(&[AccountMeta::new_readonly(market_rec, false), AccountMeta::new(cfp, false)]);
    assert!(r.is_err(), "beta_market not last: refused");
    w.admin_close_slab(&[AccountMeta::new(cfp, false), AccountMeta::new_readonly(market_rec, false)])
        .expect("payee in the tail, beta_market last");
    assert!(w.closed());
    assert_eq!(w.svm.get_account(&cfp).map_or(0, |a| a.lamports), 0, "payee PDA drained");
}
