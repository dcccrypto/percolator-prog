//! P1 F4 -- CloseSlab must never burn an owed fee leg.
//!
//! Ledger: `percolator-ops/ledger/fee-flow-audit-2026-09-29.md` F4. Before P1,
//! `handle_close_slab` ran the terminal retirement with `additional_reserved = 0`,
//! which SPL-burns ALL unbudgeted insurance -- and the four fee legs (protocol,
//! creator, LP, staker) live exactly there. P1 makes CloseSlab refuse with
//! `CloseSlabFeesOutstanding` = Custom(71) while any leg is owed, and allows
//! tag 87 on a terminal-empty Resolved market (folding an orphaned LP leg into the
//! staker leg first) so every leg has an exit before close.
//!
//! Every fixture here drives REAL instructions end to end: InitMarket, tag 85
//! (SetProtocolFeeAuthority, with a mocked ProgramData since LiteSVM mounts the
//! wrapper under the non-upgradeable loader), stake tag 19 Bind, Deposit,
//! fee-bearing TradeNoCpi, Withdraw, ClosePortfolio, ResolveMarket, tags 84/90/87,
//! CloseSlab. The only byte-level fixture writes are (a) the crafted v4 stake pool
//! (same as `v16_fee_split.rs`), (b) the SPL mint supply (placeholder mint), and
//! (c) in test 4 only, the LP-vault sentinel stamped on one backing bucket, because
//! a real LP vault's domain cannot be torn down to terminal-empty (dead-share floor).

mod common;

use common::{
    assemble_five_program_svm, assert_custom, make_mint_data, make_token_data, send_ixs,
    spl_token_classic_id, PERCOLATOR_MAINNET, STAKE_ID,
};
use percolator_prog::ix::Instruction as ProgInstruction;
use percolator_prog::state;
use solana_program::instruction::{AccountMeta, Instruction};
use solana_sdk::transaction::TransactionError;
use solana_sdk::{account::Account, pubkey::Pubkey, signature::Keypair, signer::Signer};
use spl_token::solana_program::program_pack::Pack;
use spl_token::state::{Account as TokenAccount, Mint};

const MAX_ASSETS: u16 = 2;
const POS_SCALE: i128 = 1_000_000;
const SIZE_Q: i128 = POS_SCALE * 100_000;
const PRICE: u64 = 100;
const FEE_BPS: u64 = 500;
const DEPOSIT: u128 = 30_000_000_000;
const MINT_SUPPLY: u64 = 1_000_000_000_000_000;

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

/// v4 StakePool (408 B) -- copied from `v16_fee_split.rs::craft_stake_pool_v4`.
#[allow(clippy::too_many_arguments)]
fn craft_stake_pool_v4(
    market: &Pubkey,
    admin: &Pubkey,
    collateral_mint: &Pubkey,
    lp_mint: &Pubkey,
    stake_vault: &Pubkey,
    total_lp_supply: u64,
    percolator_program: &Pubkey,
    vault_authority_bump: u8,
) -> Vec<u8> {
    let mut d = vec![0u8; 480]; // v5 (Phase 4 item 6): 408 -> 480
    d[0] = 1;
    d[1] = 255;
    d[2] = vault_authority_bump;
    d[8..40].copy_from_slice(market.as_ref());
    d[40..72].copy_from_slice(admin.as_ref());
    d[72..104].copy_from_slice(collateral_mint.as_ref());
    d[104..136].copy_from_slice(lp_mint.as_ref());
    d[136..168].copy_from_slice(stake_vault.as_ref());
    d[176..184].copy_from_slice(&total_lp_supply.to_le_bytes());
    d[224..256].copy_from_slice(percolator_program.as_ref());
    d[320..328].copy_from_slice(b"SPOOL_V1");
    d[328] = 5; // CURRENT_VERSION (v5)
    d[408] = 1; // v5 risk_mode = FIRST_LOSS (tag 87 pays first-loss pools only)
    d
}

struct Env {
    svm: litesvm::LiteSVM,
    payer: Keypair,
    admin: Keypair,
    fee_auth: Keypair,
    market: Pubkey,
    market_kp: Keypair, // D26: InitMarket requires the market account's signature
    mint: Pubkey,
    vault: Pubkey,
    vault_authority: Pubkey,
    pool_pda: Pubkey,
    stake_vault: Pubkey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Legs {
    protocol_accrued: u128,
    protocol_withdrawn: u128,
    lp_accrued: u128,
    lp_withdrawn: u128,
    ins_accrued: u128,
    ins_withdrawn: u128,
    creator_cfg: u64,
    creator_asset0: u64,
}

impl Legs {
    fn creator_owed(&self) -> u128 {
        self.creator_cfg as u128 + self.creator_asset0 as u128
    }
    fn total_accrued(&self) -> u128 {
        self.protocol_accrued + self.lp_accrued + self.ins_accrued + self.creator_owed()
    }
}

impl Env {
    fn new() -> Self {
        Self::build(true, false)
    }

    /// `bind`: run the real stake tag-19 Bind (else asset 0's `insurance_authority` stays the
    /// creator's key, i.e. UNBOUND). `burn_asset_admin`: burn asset 0's `asset_admin` via the
    /// real tag 65 after the bind, so the creator pot has no signer left.
    fn build(bind: bool, burn_asset_admin: bool) -> Self {
        let mut svm = assemble_five_program_svm(Pubkey::new_unique());
        let payer = Keypair::new();
        let admin = Keypair::new();
        let fee_auth = Keypair::new();
        let market_kp = Keypair::new(); // D26: InitMarket requires the market account's signature
        let market = market_kp.pubkey();
        let mint = Pubkey::new_unique();
        let (vault_authority, _) =
            Pubkey::find_program_address(&[b"vault", market.as_ref()], &PERCOLATOR_MAINNET);
        let vault = canonical_vault_ata(&vault_authority, &mint);
        svm.airdrop(&payer.pubkey(), 1_000_000_000_000).unwrap();
        svm.airdrop(&admin.pubkey(), 1_000_000_000_000).unwrap();
        svm.airdrop(&fee_auth.pubkey(), 1_000_000_000).unwrap();

        // Placeholder mint with a large tracked supply so an SPL Burn (the F4 bug
        // path) is observable as a supply decrease instead of an underflow.
        let mut mint_data = make_mint_data();
        {
            let mut m = Mint::unpack(&mint_data).unwrap();
            m.supply = MINT_SUPPLY;
            Mint::pack(m, &mut mint_data).unwrap();
        }
        let mut env = Env {
            svm,
            payer,
            admin,
            fee_auth,
            market,
            market_kp,
            mint,
            vault,
            vault_authority,
            pool_pda: Pubkey::default(),
            stake_vault: Pubkey::default(),
        };
        env.plant(mint, mint_data, spl_token_classic_id());
        env.plant(
            vault,
            make_token_data(mint, vault_authority, 0),
            spl_token_classic_id(),
        );
        let market_len = state::market_account_len_for_capacity(MAX_ASSETS as usize).unwrap();
        env.plant(market, vec![0u8; market_len], PERCOLATOR_MAINNET);
        env.init_market();
        env.set_protocol_fee_authority_via_tag85();
        env.setup_stake_pool(bind);
        if burn_asset_admin {
            env.burn_asset_admin();
        }
        env
    }

    /// Real tag 65 `UpdateAssetAuthority { kind: ASSET_AUTH_ADMIN, new_pubkey: 0 }`.
    fn burn_asset_admin(&mut self) {
        let admin = self.admin.insecure_clone();
        let authority_epoch = self.authority_epoch(0);
        self.send(
            ProgInstruction::UpdateAssetAuthority {
                market_id: 1,
                asset_index: 0,
                kind: 0,
                new_pubkey: [0u8; 32],
                authority_epoch,
            }
            .encode(),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
            ],
            &[&admin],
        )
        .expect("burn asset 0 asset_admin (tag 65)");
        assert_eq!(self.asset0_profile().asset_admin, [0u8; 32]);
    }

    fn asset0_profile(&self) -> state::AssetOracleProfileV16 {
        let mut data = self.svm.get_account(&self.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        let n = core::mem::size_of::<state::AssetOracleProfileV16>();
        bytemuck::pod_read_unaligned(&group.markets[0].wrapper[..n])
    }

    fn plant(&mut self, key: Pubkey, data: Vec<u8>, owner: Pubkey) {
        self.svm
            .set_account(
                key,
                Account {
                    lamports: 1_000_000_000,
                    data,
                    owner,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
    }

    fn new_token_account(&mut self, owner: Pubkey, amount: u64) -> Pubkey {
        let k = Pubkey::new_unique();
        self.plant(
            k,
            make_token_data(self.mint, owner, amount),
            spl_token_classic_id(),
        );
        k
    }

    fn send(
        &mut self,
        ix_data: Vec<u8>,
        accounts: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<(), TransactionError> {
        let payer = self.payer.insecure_clone();
        let ix = Instruction {
            program_id: PERCOLATOR_MAINNET,
            accounts,
            data: ix_data,
        };
        send_ixs(&mut self.svm, &payer, vec![ix], signers)
    }

    fn authority_epoch(&self, asset: usize) -> u64 {
        state::read_asset_control_sequences(
            &self.svm.get_account(&self.market).unwrap().data,
            asset,
        )
        .unwrap()
        .authority_epoch
    }

    fn init_market(&mut self) {
        let admin = self.admin.insecure_clone();
        self.send(
            ProgInstruction::InitMarket {
                max_portfolio_assets: MAX_ASSETS,
                h_min: 0,
                h_max: 10,
                initial_price: PRICE,
                min_nonzero_mm_req: 1,
                min_nonzero_im_req: 2,
                maintenance_margin_bps: 10_000,
                initial_margin_bps: 10_000,
                max_trading_fee_bps: 10_000,
                // INV-046 finding 6 (upstream 5e286a61): a signed `fee_bps` is a ceiling, not the
                // charge. The trades here sign FEE_BPS and expect it charged, so it is installed
                // as the market's base fee (as upstream did).
                trade_fee_base_bps: FEE_BPS,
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
            }
            .encode(),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, true),
                AccountMeta::new_readonly(self.mint, false),
            ],
            &[&admin, &self.market_kp.insecure_clone()],
        )
        .expect("InitMarket");
    }

    /// Real tag 85. `InitMarket` hardcodes `PROTOCOL_FEE_AUTHORITY_DEFAULT`, whose key
    /// the test does not hold; rotate it to `fee_auth` through the real upgrade-authority
    /// gate, with a ProgramData account matching `read_program_data_upgrade_authority`.
    fn set_protocol_fee_authority_via_tag85(&mut self) {
        let admin = self.admin.insecure_clone();
        let (program_data_key, _) = Pubkey::find_program_address(
            &[PERCOLATOR_MAINNET.as_ref()],
            &solana_sdk::bpf_loader_upgradeable::id(),
        );
        let mut pd = vec![0u8; 45];
        pd[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd[12] = 1;
        pd[13..45].copy_from_slice(admin.pubkey().as_ref());
        self.plant(
            program_data_key,
            pd,
            solana_sdk::bpf_loader_upgradeable::id(),
        );
        self.send(
            ProgInstruction::SetProtocolFeeAuthority {
                new_authority: self.fee_auth.pubkey().to_bytes(),
            }
            .encode(),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new_readonly(program_data_key, false),
                AccountMeta::new(self.market, false),
            ],
            &[&admin],
        )
        .expect("SetProtocolFeeAuthority (tag 85)");
        let data = self.svm.get_account(&self.market).unwrap().data;
        let (cfg, _, _, _) = state::read_market_config_mode_and_capacity(&data).unwrap();
        assert_eq!(
            cfg.protocol_fee_authority,
            self.fee_auth.pubkey().to_bytes()
        );
    }

    /// Crafted v4 pool + (optionally) REAL stake tag 19 Bind (same as `v16_fee_split.rs`).
    /// `asset_admin` is NOT burned here: tag 90 is gated on it.
    fn setup_stake_pool(&mut self, bind: bool) {
        let (pool_pda, _) =
            Pubkey::find_program_address(&[b"stake_pool", self.market.as_ref()], &STAKE_ID);
        let (vault_auth, vault_auth_bump) =
            Pubkey::find_program_address(&[b"vault_auth", pool_pda.as_ref()], &STAKE_ID);
        let stake_vault = self.new_token_account(vault_auth, 0);
        // authfreeze-d5d3ee7: InitMarket births asset 0's insurance keys = this vault_auth (frozen), so the old
        // "pool exists but unbound" state is unreachable. `bind = false` now means NO POOL AT ALL (the creator
        // never ran stake InitPool): nothing is planted at the pool address.
        assert_eq!(self.asset0_profile().insurance_authority, vault_auth.to_bytes(), "born bound");
        if !bind {
            self.pool_pda = pool_pda;
            self.stake_vault = stake_vault;
            return;
        }
        let pool_bytes = craft_stake_pool_v4(
            &self.market,
            &self.admin.pubkey(),
            &self.mint,
            &Pubkey::new_unique(),
            &stake_vault,
            1_000,
            &PERCOLATOR_MAINNET,
            vault_auth_bump,
        );
        self.plant(pool_pda, pool_bytes, STAKE_ID);
        self.pool_pda = pool_pda;
        self.stake_vault = stake_vault;
        let admin = self.admin.insecure_clone();
        let payer = self.payer.insecure_clone();
        let ix = Instruction {
            program_id: STAKE_ID,
            accounts: vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(pool_pda, false), // stake 0f88ff1+: a v5 bind records the seed, pool must be writable
                AccountMeta::new_readonly(vault_auth, false),
                AccountMeta::new(self.market, false),
                AccountMeta::new_readonly(PERCOLATOR_MAINNET, false),
            ],
            data: vec![19u8],
        };
        // Stake 0f88ff1+ binds single-asset markets only (M-1b, error 48). This fixture needs two asset
        // slots (asset 1 carries a creator pot), so present max_market_slots = 1 for the bind only.
        self.poke_max_market_slots(1);
        send_ixs(&mut self.svm, &payer, vec![ix], &[&admin]).expect("stake Bind (tag 19)");
        self.poke_max_market_slots(MAX_ASSETS as u32);
        assert_eq!(
            self.asset0_profile().insurance_authority,
            vault_auth.to_bytes()
        );
    }

    fn market_closed(&self) -> bool {
        self.svm.get_account(&self.market).unwrap().data.len()
            == percolator_prog::constants::HEADER_LEN
    }

    fn create_portfolio(&mut self, owner: &Keypair) -> Pubkey {
        self.svm.airdrop(&owner.pubkey(), 1_000_000_000).unwrap();
        let portfolio_kp = Keypair::new(); // D26: InitPortfolio requires the portfolio account's signature
        let portfolio = portfolio_kp.pubkey();
        let len = state::portfolio_account_len_for_market_slots(MAX_ASSETS as usize).unwrap();
        self.plant(portfolio, vec![0u8; len], PERCOLATOR_MAINNET);
        self.send(
            ProgInstruction::InitPortfolio.encode(),
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, true),
            ],
            &[owner, &portfolio_kp],
        )
        .expect("InitPortfolio");
        portfolio
    }

    fn identity(&self, portfolio: Pubkey) -> (u64, u64, u64) {
        let data = self.svm.get_account(&portfolio).unwrap().data;
        (
            state::read_portfolio_id(&data).unwrap(),
            state::read_portfolio_matcher_sequence(&data).unwrap(),
            state::read_portfolio_position_epoch(&data).unwrap(),
        )
    }

    fn capital_and_pnl(&self, portfolio: Pubkey) -> (u128, i128) {
        let data = self.svm.get_account(&portfolio).unwrap().data;
        let p = state::read_portfolio_boxed_for_market_slots(&data, MAX_ASSETS as usize).unwrap();
        (p.capital, p.pnl)
    }

    fn deposit(&mut self, owner: &Keypair, portfolio: Pubkey, amount: u128) {
        let source = self.new_token_account(owner.pubkey(), amount as u64);
        let (portfolio_id, expected_sequence, _) = self.identity(portfolio);
        self.send(
            ProgInstruction::Deposit {
                portfolio_id,
                expected_sequence,
                amount,
            }
            .encode(),
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(source, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(spl_token_classic_id(), false),
            ],
            &[owner],
        )
        .expect("Deposit");
    }

    #[allow(clippy::too_many_arguments)]
    fn trade(&mut self, owner_a: &Keypair, a: Pubkey, owner_b: &Keypair, b: Pubkey, size_q: i128) {
        let (a_id, _, a_epoch) = self.identity(a);
        let (b_id, _, b_epoch) = self.identity(b);
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                market_id: 1,
                asset_index: 0,
                size_q,
                exec_price: PRICE,
                fee_bps: FEE_BPS,
                backing_fee_cap_bps: 10_000,
            }
            .encode(),
            vec![
                AccountMeta::new(owner_a.pubkey(), true),
                AccountMeta::new(owner_b.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(a, false),
                AccountMeta::new(b, false),
            ],
            &[owner_a, owner_b],
        )
        .expect("fee-bearing TradeNoCpi");
    }

    /// Withdraw the portfolio's entire capital; returns the amount withdrawn.
    fn withdraw_all(&mut self, owner: &Keypair, portfolio: Pubkey) -> u128 {
        let (capital, pnl) = self.capital_and_pnl(portfolio);
        assert_eq!(pnl, 0, "flat at the entry price: no pnl to settle");
        let dest = self.new_token_account(owner.pubkey(), 0);
        let (portfolio_id, expected_sequence, _) = self.identity(portfolio);
        self.send(
            ProgInstruction::Withdraw {
                portfolio_id,
                expected_sequence,
                amount: capital,
            }
            .encode(),
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token_classic_id(), false),
            ],
            &[owner],
        )
        .expect("Withdraw");
        assert_eq!(self.token_amount(dest) as u128, capital);
        capital
    }

    fn close_portfolio(&mut self, owner: &Keypair, portfolio: Pubkey) {
        let (portfolio_id, expected_sequence, position_epoch) = self.identity(portfolio);
        self.send(
            ProgInstruction::ClosePortfolio {
                portfolio_id,
                expected_sequence,
                position_epoch,
            }
            .encode(),
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
            ],
            &[owner],
        )
        .expect("ClosePortfolio");
    }

    fn resolve(&mut self) {
        let admin = self.admin.insecure_clone();
        let authority_epoch = self.authority_epoch(0);
        let asset_generation_frontier = state::read_asset_generation_frontier(
            &self.svm.get_account(&self.market).unwrap().data,
        )
        .unwrap();
        self.send(
            ProgInstruction::ResolveMarket {
                asset_generation_frontier,
                authority_epoch,
            }
            .encode(),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
            ],
            &[&admin],
        )
        .expect("ResolveMarket");
        let (mode, _, _) = self.header_mode_ctot_count();
        assert_eq!(mode, 1, "market must actually be Resolved");
    }

    fn withdraw_protocol_fee(&mut self) -> Result<Pubkey, TransactionError> {
        let fee_auth = self.fee_auth.insecure_clone();
        let dest = self.new_token_account(fee_auth.pubkey(), 0);
        let authority_epoch = state::read_protocol_fee_authority_epoch(
            &self.svm.get_account(&self.market).unwrap().data,
        )
        .unwrap();
        self.send(
            ProgInstruction::WithdrawProtocolFee {
                amount: 0,
                authority_epoch,
            }
            .encode(),
            vec![
                AccountMeta::new(fee_auth.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token_classic_id(), false),
            ],
            &[&fee_auth],
        )
        .map(|_| dest)
    }

    fn withdraw_creator_fee(&mut self, amount: u128) -> Result<Pubkey, TransactionError> {
        let admin = self.admin.insecure_clone();
        let dest = self.new_token_account(admin.pubkey(), 0);
        let authority_epoch = self.authority_epoch(0);
        self.send(
            ProgInstruction::WithdrawCreatorFee {
                amount,
                asset_index: 0,
                authority_epoch,
            }
            .encode(),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token_classic_id(), false),
            ],
            &[&admin],
        )
        .map(|_| dest)
    }

    fn withdraw_to_stake(&mut self) -> Result<(), TransactionError> {
        let cranker = Keypair::new();
        self.svm.airdrop(&cranker.pubkey(), 1_000_000_000).unwrap();
        self.send(
            ProgInstruction::WithdrawInsuranceReserveToStake.encode(),
            vec![
                AccountMeta::new(cranker.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new_readonly(self.pool_pda, false),
                AccountMeta::new(self.stake_vault, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token_classic_id(), false),
            ],
            &[&cranker],
        )
    }

    /// CloseSlab with the primary mint at index 6 so the unbudgeted-residue burn CAN run
    /// (that is the F4 bug path). Returns the admin's sweep destination.
    fn close_slab(&mut self) -> (Result<(), TransactionError>, Pubkey) {
        let admin = self.admin.insecure_clone();
        let dest = self.new_token_account(admin.pubkey(), 0);
        let authority_epoch = self.authority_epoch(0);
        let mut metas = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.vault, false),
            AccountMeta::new_readonly(self.vault_authority, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(spl_token_classic_id(), false),
            AccountMeta::new(self.mint, false),
        ];
        // authfreeze-d5d3ee7: a market with no stake pool passes its (empty) derived pool address so CloseSlab
        // can see that no pool exists (`stake_pool_provably_absent`).
        if self.svm.get_account(&self.pool_pda).map_or(true, |a| a.data.is_empty()) {
            metas.push(AccountMeta::new_readonly(self.pool_pda, false));
        }
        let res = self.send(ProgInstruction::CloseSlab { authority_epoch }.encode(), metas, &[&admin]);
        (res, dest)
    }

    fn token_amount(&self, key: Pubkey) -> u64 {
        TokenAccount::unpack(&self.svm.get_account(&key).unwrap().data)
            .unwrap()
            .amount
    }

    /// SPL balance, or `None` when the token account was closed.
    fn token_amount_opt(&self, key: Pubkey) -> Option<u64> {
        let acct = self.svm.get_account(&key)?;
        if acct.data.len() < TokenAccount::LEN || acct.lamports == 0 {
            return None;
        }
        TokenAccount::unpack(&acct.data).ok().map(|a| a.amount)
    }

    fn mint_supply(&self) -> u64 {
        Mint::unpack(&self.svm.get_account(&self.mint).unwrap().data)
            .unwrap()
            .supply
    }

    fn legs(&self) -> Legs {
        let mut data = self.svm.get_account(&self.market).unwrap().data;
        let (cfg, _, _, _) = state::read_market_config_mode_and_capacity(&data).unwrap();
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        let n = core::mem::size_of::<state::AssetOracleProfileV16>();
        let p0: state::AssetOracleProfileV16 =
            bytemuck::pod_read_unaligned(&group.markets[0].wrapper[..n]);
        let p1: state::AssetOracleProfileV16 =
            bytemuck::pod_read_unaligned(&group.markets[1].wrapper[..n]);
        assert_eq!(p1.creator_fee_claimable_atoms, 0, "asset 1 never traded");
        Legs {
            protocol_accrued: cfg.protocol_fee_accrued_atoms,
            protocol_withdrawn: cfg.protocol_fee_withdrawn_atoms,
            lp_accrued: cfg.lp_fee_accrued_atoms,
            lp_withdrawn: cfg.lp_fee_withdrawn_atoms,
            ins_accrued: cfg.insurance_reserve_accrued_atoms,
            ins_withdrawn: cfg.insurance_reserve_withdrawn_atoms,
            creator_cfg: cfg.creator_fee_claimable_atoms,
            creator_asset0: p0.creator_fee_claimable_atoms,
        }
    }

    fn header_mode_ctot_count(&self) -> (u8, u128, u64) {
        let mut data = self.svm.get_account(&self.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        (
            group.header.mode,
            group.header.c_tot.get(),
            group.header.materialized_portfolio_count.get(),
        )
    }

    fn header_insurance_vault(&self) -> (u128, u128) {
        let mut data = self.svm.get_account(&self.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        (group.header.insurance.get(), group.header.vault.get())
    }
}

/// Two traders, one open + one close fee-bearing trade (taker pays 500 bps on 10M
/// notional each time), both flat at the entry price. Returns
/// (env, taker, taker_pf, maker, maker_pf, fees_charged) where `fees_charged` is
/// measured from the traders' side: total deposited minus total withdrawable capital.
fn traded_flat_market() -> (Env, Keypair, Pubkey, Keypair, Pubkey, u128) {
    traded_flat_market_in(Env::new())
}

fn traded_flat_market_in(mut env: Env) -> (Env, Keypair, Pubkey, Keypair, Pubkey, u128) {
    let taker = Keypair::new();
    let maker = Keypair::new();
    let taker_pf = env.create_portfolio(&taker);
    let maker_pf = env.create_portfolio(&maker);
    env.deposit(&taker, taker_pf, DEPOSIT);
    env.deposit(&maker, maker_pf, DEPOSIT);
    env.trade(&taker, taker_pf, &maker, maker_pf, SIZE_Q);
    env.trade(&taker, taker_pf, &maker, maker_pf, -SIZE_Q);
    let (tc, _) = env.capital_and_pnl(taker_pf);
    let (mc, _) = env.capital_and_pnl(maker_pf);
    let fees_charged = 2 * DEPOSIT - tc - mc;
    assert!(fees_charged > 0, "the trades must have charged a real fee");
    let legs = env.legs();
    assert_eq!(
        legs.total_accrued(),
        fees_charged,
        "every charged atom must be booked to exactly one of the four legs"
    );
    assert!(legs.protocol_accrued > 0 && legs.lp_accrued > 0 && legs.ins_accrued > 0);
    assert!(legs.creator_owed() > 0, "default split pays the creator");
    (env, taker, taker_pf, maker, maker_pf, fees_charged)
}

/// Terminal-empty: both portfolios withdrawn + closed, then ResolveMarket.
fn terminal_empty_market_with_fees() -> (Env, u128) {
    terminal_empty_market_with_fees_in(Env::new())
}

fn terminal_empty_market_with_fees_in(env: Env) -> (Env, u128) {
    let (mut env, taker, taker_pf, maker, maker_pf, fees) = traded_flat_market_in(env);
    env.withdraw_all(&taker, taker_pf);
    env.withdraw_all(&maker, maker_pf);
    env.close_portfolio(&taker, taker_pf);
    env.close_portfolio(&maker, maker_pf);
    env.resolve();
    let (mode, c_tot, count) = env.header_mode_ctot_count();
    assert_eq!((mode, c_tot, count), (1, 0, 0), "terminal-empty Resolved");
    assert_eq!(
        env.token_amount(env.vault) as u128,
        fees,
        "after every trader left, the vault holds exactly the fee legs"
    );
    (env, fees)
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. CloseSlab refuses (Custom 71) while any fee leg is owed; nothing is burned.
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn p1_f4_close_slab_refuses_with_custom_71_while_fee_legs_outstanding() {
    let (mut env, fees) = terminal_empty_market_with_fees();
    let legs0 = env.legs();
    let lp_owed = legs0.lp_accrued - legs0.lp_withdrawn;
    let vault0 = env.token_amount(env.vault);
    let supply0 = env.mint_supply();

    // Call 1 (P1-W1): the re-book step. Bound stake pool, no LP-vault domain -> the LP leg
    // is re-booked onto the staker leg; persisted, Ok, market NOT closed, nothing moves.
    let (res, dest) = env.close_slab();
    res.expect("CloseSlab re-book step");
    assert!(
        !env.market_closed(),
        "the re-book step must not close the market"
    );
    let legs1 = env.legs();
    assert_eq!(legs1.lp_withdrawn, legs1.lp_accrued, "LP leg re-booked");
    assert_eq!(
        legs1.ins_accrued,
        legs0.ins_accrued + lp_owed,
        "... onto the staker leg"
    );
    assert_eq!(
        legs1.protocol_accrued, legs0.protocol_accrued,
        "bound: staker leg stays"
    );
    assert_eq!(
        legs1.creator_owed(),
        legs0.creator_owed(),
        "live asset_admin: creator stays"
    );
    assert_eq!(
        legs1.total_accrued() - lp_owed,
        fees,
        "re-book conserves the owed total"
    );
    assert_eq!(env.token_amount(env.vault), vault0);
    assert_eq!(env.mint_supply(), supply0);
    assert_eq!(env.token_amount(dest), 0);

    // Call 2: nothing left to re-book; legs are claimable and backed -> Custom(71).
    let legs_before = env.legs();
    let vault_before = env.token_amount(env.vault);
    let supply_before = env.mint_supply();
    let market_before = env.svm.get_account(&env.market).unwrap();

    let (res, dest) = env.close_slab();

    let vault_after = env.token_amount_opt(env.vault);
    let supply_after = env.mint_supply();
    let dest_after = env.token_amount_opt(dest);
    println!(
        "EVIDENCE F4 close_slab: result={res:?} fees_owed={fees} vault {vault_before} -> {vault_after:?} \
         mint_supply {supply_before} -> {supply_after} (burned={}) admin_dest={dest_after:?} closed={}",
        supply_before - supply_after,
        env.market_closed()
    );

    assert_custom(res, 71, "CloseSlab on a market that still owes fee legs");
    assert_eq!(
        vault_after,
        Some(vault_before),
        "vault SPL balance unchanged"
    );
    assert_eq!(supply_after, supply_before, "nothing burned");
    assert_eq!(dest_after, Some(0), "nothing swept to the admin");
    let market_after = env.svm.get_account(&env.market).unwrap();
    assert_eq!(
        market_after.data, market_before.data,
        "market bytes unchanged"
    );
    assert_eq!(market_after.lamports, market_before.lamports);
    assert_eq!(env.legs(), legs_before, "no leg marked paid");
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. Happy path: 84 + 90 + terminal 87 (staker + folded LP), then CloseSlab.
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn p1_f4_claim_all_legs_then_close_slab_conserves_every_fee_atom() {
    let (mut env, fees) = terminal_empty_market_with_fees();
    let legs0 = env.legs();
    assert_eq!(
        (
            legs0.protocol_withdrawn,
            legs0.lp_withdrawn,
            legs0.ins_withdrawn
        ),
        (0, 0, 0)
    );
    let supply0 = env.mint_supply();

    // Protocol leg (tag 84, amount 0 = all).
    let proto_dest = env
        .withdraw_protocol_fee()
        .expect("tag 84 on terminal-empty Resolved");
    let protocol_claimed = env.token_amount(proto_dest) as u128;
    assert_eq!(protocol_claimed, legs0.protocol_accrued);

    // Creator leg (tag 90, exact).
    let creator_owed = legs0.creator_owed();
    let creator_dest = env
        .withdraw_creator_fee(creator_owed)
        .expect("tag 90 on terminal-empty Resolved");
    let creator_claimed = env.token_amount(creator_dest) as u128;
    assert_eq!(creator_claimed, creator_owed);

    // Tag 87 on the terminal-empty market: staker leg + folded LP leg.
    let legs1 = env.legs();
    let ins_owed = legs1.ins_accrued - legs1.ins_withdrawn;
    let lp_owed = legs1.lp_accrued - legs1.lp_withdrawn;
    assert!(ins_owed > 0 && lp_owed > 0);
    let stake_before = env.token_amount(env.stake_vault);
    let vault_before_87 = env.token_amount(env.vault);
    env.withdraw_to_stake()
        .expect("tag 87 must be allowed on a terminal-empty Resolved market");
    let stake_received = (env.token_amount(env.stake_vault) - stake_before) as u128;
    let legs2 = env.legs();
    println!(
        "EVIDENCE tag87 terminal: ins_owed={ins_owed} lp_owed={lp_owed} stake_received={stake_received} \
         legs_after={legs2:?}"
    );
    assert_eq!(
        stake_received,
        ins_owed + lp_owed,
        "stake vault receives exactly insurance_reserve_owed + lp_owed"
    );
    assert_eq!(
        (vault_before_87 - env.token_amount(env.vault)) as u128,
        stake_received
    );
    assert_eq!(
        legs2.lp_withdrawn, legs2.lp_accrued,
        "lp_fee_withdrawn == lp_fee_accrued"
    );
    assert_eq!(
        legs2.ins_withdrawn, legs2.ins_accrued,
        "insurance_reserve_withdrawn == insurance_reserve_accrued"
    );
    assert_eq!(
        legs2.ins_accrued,
        legs1.ins_accrued + lp_owed,
        "the LP leg was re-booked onto the staker leg"
    );
    assert_eq!(
        env.token_amount(env.vault),
        0,
        "vault fully drained of fee legs"
    );
    let (ins, vault_hdr) = env.header_insurance_vault();
    assert_eq!((ins, vault_hdr), (0, 0));

    // Now CloseSlab succeeds and burns NOTHING.
    let (res, dest) = env.close_slab();
    res.expect("CloseSlab once every fee leg is claimed");
    assert_eq!(env.mint_supply(), supply0, "no atom burned at close");
    assert_eq!(env.token_amount(dest), 0, "no residue swept to the admin");
    assert!(env.market_closed(), "market closed to its tombstone");

    // Conservation, to the atom.
    assert_eq!(
        fees,
        protocol_claimed + creator_claimed + stake_received,
        "total fees charged == protocol claimed + creator claimed + stake vault received"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Tag 87 on a Resolved market that still has a materialized portfolio: 21.
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn p1_f4_tag87_on_resolved_market_with_live_portfolio_is_engine_lock_active() {
    let (mut env, taker, taker_pf, _maker, _maker_pf, _fees) = traded_flat_market();
    // One trader leaves; the maker's portfolio stays materialized with capital.
    env.withdraw_all(&taker, taker_pf);
    env.close_portfolio(&taker, taker_pf);
    env.resolve();
    let (mode, c_tot, count) = env.header_mode_ctot_count();
    assert_eq!(mode, 1);
    assert!(c_tot > 0, "maker capital still in the market");
    assert_eq!(count, 1, "one portfolio still materialized");

    let legs_before = env.legs();
    assert!(legs_before.ins_accrued > legs_before.ins_withdrawn);
    assert!(legs_before.lp_accrued > legs_before.lp_withdrawn);
    let stake_before = env.token_amount(env.stake_vault);
    let vault_before = env.token_amount(env.vault);

    assert_custom(
        env.withdraw_to_stake(),
        21, // EngineLockActive
        "tag 87 on a non-terminal Resolved market",
    );
    assert_eq!(
        env.token_amount(env.stake_vault),
        stake_before,
        "no tokens moved"
    );
    assert_eq!(env.token_amount(env.vault), vault_before);
    assert_eq!(env.legs(), legs_before, "no leg folded or marked paid");
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. LP-vault-funded domain: terminal 87 must NOT fold the LP leg.
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn p1_f4_tag87_terminal_does_not_fold_lp_leg_when_lp_vault_domain_present() {
    let (mut env, _fees) = terminal_empty_market_with_fees();
    // Stamp asset 0's long backing bucket as an LP-vault-bound domain (non-Empty status,
    // expiry = LP_VAULT_BACKING_EXPIRY_SLOT) -- the exact signal
    // `lp_vault_funded_backing_domain_present_view` and CloseSlab's dead-share guard scan for.
    // `Expired` with zero amounts is the only non-Empty shape the engine's static bucket
    // validation accepts without real backing atoms (a `Fresh` stamp with 0 backing fails
    // `validate_shape` with EngineInvalidConfig, Custom(14)).
    {
        let mut acct = env.svm.get_account(&env.market).unwrap();
        let market_id = state::read_market_trade_preflight(&acct.data, 0).unwrap().3;
        {
            let (_, group) = state::market_view_mut(&mut acct.data).unwrap();
            let b = &mut group.markets[0].engine.backing_long;
            b.status = 2; // BackingBucketStatusV16::Expired
            b.market_id = percolator::V16PodU64::new(market_id);
            b.expiry_slot = percolator::V16PodU64::new(
                percolator_prog::constants::LP_VAULT_BACKING_EXPIRY_SLOT,
            );
        }
        env.svm.set_account(env.market, acct).unwrap();
    }
    let legs0 = env.legs();
    let ins_owed = legs0.ins_accrued - legs0.ins_withdrawn;
    let lp_owed = legs0.lp_accrued - legs0.lp_withdrawn;
    assert!(lp_owed > 0);
    let stake_before = env.token_amount(env.stake_vault);

    env.withdraw_to_stake()
        .expect("tag 87 still pays the staker leg on a terminal-empty market");
    let stake_received = (env.token_amount(env.stake_vault) - stake_before) as u128;
    let legs1 = env.legs();
    println!("EVIDENCE lp-vault domain: ins_owed={ins_owed} lp_owed={lp_owed} stake_received={stake_received}");
    assert_eq!(stake_received, ins_owed, "only the staker leg moved");
    assert_eq!(
        legs1.lp_withdrawn, legs0.lp_withdrawn,
        "lp_fee_withdrawn unchanged"
    );
    assert_eq!(
        legs1.ins_accrued, legs0.ins_accrued,
        "LP leg NOT folded into staker leg"
    );
    assert_eq!(legs1.ins_withdrawn, legs0.ins_accrued);

    // CloseSlab is blocked by the dead-share guard first (21), before the fee check.
    let (res, _) = env.close_slab();
    assert_custom(res, 21, "CloseSlab with an LP-vault-bound domain present");
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. P1-W1: NO stake pool (authfreeze-d5d3ee7: every market is born bound, so "unbound" is now "the creator
//    never created the pool") -> CloseSlab re-books staker + LP legs onto protocol.
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn p1_w1_unbound_stake_rebooks_staker_and_lp_legs_to_protocol_then_closes() {
    let (mut env, fees) = terminal_empty_market_with_fees_in(Env::build(false, false));
    let legs0 = env.legs();
    let lp_owed = legs0.lp_accrued - legs0.lp_withdrawn;
    let ins_owed = legs0.ins_accrued - legs0.ins_withdrawn;
    let creator_owed = legs0.creator_owed();
    let supply0 = env.mint_supply();
    // No pool: tag 87 has no destination on this market.
    assert!(env.withdraw_to_stake().is_err(), "tag 87 on a market with no stake pool");

    // Claim everything claimable first (84 = its own leg, 90 = creator).
    let d = env.withdraw_protocol_fee().expect("tag 84");
    let mut protocol_claimed = env.token_amount(d) as u128;
    assert_eq!(protocol_claimed, legs0.protocol_accrued);
    let d = env.withdraw_creator_fee(creator_owed).expect("tag 90");
    let creator_claimed = env.token_amount(d) as u128;
    assert_eq!(creator_claimed, creator_owed);

    // CloseSlab #1: re-book step (LP -> staker -> protocol), Ok, NOT closed.
    let vault_before = env.token_amount(env.vault);
    let (res, _) = env.close_slab();
    println!(
        "EVIDENCE W1 unbound first CloseSlab: {res:?} legs={:?}",
        env.legs()
    );
    res.expect("CloseSlab re-book step on an unbound market (market must be closable)");
    assert!(!env.market_closed());
    let legs1 = env.legs();
    assert_eq!(legs1.lp_withdrawn, legs1.lp_accrued, "LP leg re-booked");
    assert_eq!(
        legs1.ins_withdrawn, legs1.ins_accrued,
        "staker leg re-booked"
    );
    assert_eq!(legs1.ins_accrued, legs0.ins_accrued + lp_owed);
    assert_eq!(
        legs1.protocol_accrued,
        legs0.protocol_accrued + lp_owed + ins_owed,
        "staker + LP legs now owed to protocol"
    );
    assert_eq!(
        env.token_amount(env.vault),
        vault_before,
        "re-book moves no tokens"
    );

    // CloseSlab #2 refuses while the re-booked protocol leg is owed.
    let (res, _) = env.close_slab();
    assert_custom(res, 71, "CloseSlab with the re-booked protocol leg owed");

    // Protocol claims the re-booked leg; then the close succeeds, burning nothing.
    let d = env.withdraw_protocol_fee().expect("tag 84 (re-booked leg)");
    let second = env.token_amount(d) as u128;
    assert_eq!(second, lp_owed + ins_owed);
    protocol_claimed += second;
    assert_eq!(env.token_amount(env.vault), 0);
    let (res, dest) = env.close_slab();
    res.expect("CloseSlab after every leg is claimed");
    assert!(env.market_closed());
    assert_eq!(env.mint_supply(), supply0, "nothing burned");
    assert_eq!(env.token_amount(dest), 0);
    assert_eq!(
        fees,
        protocol_claimed + creator_claimed,
        "conservation to the atom"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. P1-W1: burned asset_admin -> creator pot re-booked onto protocol.
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn p1_w1_burned_asset_admin_creator_pot_rebooked_to_protocol() {
    let (mut env, fees) = terminal_empty_market_with_fees_in(Env::build(true, true));
    let legs0 = env.legs();
    let creator_owed = legs0.creator_owed();
    let lp_owed = legs0.lp_accrued - legs0.lp_withdrawn;
    assert!(creator_owed > 0 && legs0.creator_asset0 > 0);
    let supply0 = env.mint_supply();
    // No signer can ever claim it: tag 90 by the ex-admin is Unauthorized.
    assert_custom(
        env.withdraw_creator_fee(creator_owed).map(|_| ()),
        8, // Unauthorized
        "tag 90 by the ex-admin after the burn",
    );

    let (res, _) = env.close_slab();
    res.expect("CloseSlab re-book step");
    assert!(!env.market_closed());
    let legs1 = env.legs();
    assert_eq!(legs1.creator_owed(), 0, "creator pot re-booked");
    assert_eq!(
        legs1.protocol_accrued,
        legs0.protocol_accrued + creator_owed,
        "... onto protocol"
    );
    assert_eq!(
        legs1.ins_accrued,
        legs0.ins_accrued + lp_owed,
        "bound: LP -> staker"
    );
    assert_eq!(
        legs1.ins_withdrawn, legs0.ins_withdrawn,
        "bound: staker leg stays"
    );

    let (res, _) = env.close_slab();
    assert_custom(res, 71, "legs still owed after re-book");
    let d = env.withdraw_protocol_fee().expect("tag 84");
    let protocol_claimed = env.token_amount(d) as u128;
    assert_eq!(protocol_claimed, legs0.protocol_accrued + creator_owed);
    let stake_before = env.token_amount(env.stake_vault);
    env.withdraw_to_stake().expect("tag 87 terminal");
    let stake_received = (env.token_amount(env.stake_vault) - stake_before) as u128;
    assert_eq!(stake_received, legs1.ins_accrued - legs1.ins_withdrawn);
    let (res, _) = env.close_slab();
    res.expect("CloseSlab after all legs claimed");
    assert!(env.market_closed());
    assert_eq!(env.mint_supply(), supply0, "nothing burned");
    assert_eq!(
        fees,
        protocol_claimed + stake_received,
        "conservation to the atom"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 7. W-S1 (v2.2 growth overnight, stake builder finding): a BOUND pool that is owed nothing
//    (v5 FEE_ONLY) must not wedge CloseSlab on the staker leg.
// ─────────────────────────────────────────────────────────────────────────────
impl Env {
    /// STATE POKE of the crafted stake pool (owned by the stake program): v5 `risk_mode` @408.
    fn set_pool_risk_mode(&mut self, risk_mode: u8) {
        let mut a = self.svm.get_account(&self.pool_pda).unwrap();
        a.data[408] = risk_mode;
        self.svm.set_account(self.pool_pda, a).unwrap();
    }

    /// CloseSlab with the stake pool appended (read-only). On a stake-owned market the pool is
    /// the signer `[0]` itself (stake tag 30 `AdminCloseSlab`, `marketauth` = pool PDA); here
    /// the creator is `marketauth`, so the pool rides at the end of the list.
    fn close_slab_with_pool(&mut self) -> Result<(), TransactionError> {
        let admin = self.admin.insecure_clone();
        let dest = self.new_token_account(admin.pubkey(), 0);
        let authority_epoch = self.authority_epoch(0);
        self.send(
            ProgInstruction::CloseSlab { authority_epoch }.encode(),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new(dest, false),
                AccountMeta::new_readonly(spl_token_classic_id(), false),
                AccountMeta::new(self.mint, false),
                AccountMeta::new_readonly(self.pool_pda, false),
            ],
            &[&admin],
        )
    }
}

/// A FEE_ONLY pool bound to the market: trades fed the staker leg, tag 87 refuses it forever
/// (59), and before W-S1 CloseSlab refused forever with 71 (the re-book only orphaned the leg
/// when `insurance_authority` was NOT the pool). Now CloseSlab, given the pool, re-books that
/// leg onto the protocol leg (tag 84 claims it); value is conserved to the atom and nothing is
/// burned. NEGATIVE CONTROL in-test: without the pool account the leg still wedges (71).
#[test]
fn ws1_fee_only_bound_pool_staker_leg_rebooks_to_protocol_then_closes() {
    let mut e = Env::build(true, false);
    e.set_pool_risk_mode(0); // v5 RISK_MODE_FEE_ONLY
    let (mut env, fees) = terminal_empty_market_with_fees_in(e);
    let supply0 = env.mint_supply();
    assert_custom(env.withdraw_to_stake(), 59, "tag 87 refuses a FEE_ONLY pool (StakePoolModeMismatch)");
    let d = env.withdraw_protocol_fee().expect("tag 84");
    let mut protocol_claimed = env.token_amount(d) as u128;
    let creator_owed = env.legs().creator_owed();
    let d = env.withdraw_creator_fee(creator_owed).expect("tag 90");
    let creator_claimed = env.token_amount(d) as u128;
    // Without the pool: LP leg -> staker leg (as before), then the staker leg wedges (71).
    let legs0 = env.legs();
    let (res, _) = env.close_slab();
    res.expect("re-book step: LP leg onto the staker leg");
    let legs1 = env.legs();
    let ins_owed = legs1.ins_accrued - legs1.ins_withdrawn;
    assert!(ins_owed > 0 && legs1.lp_withdrawn == legs1.lp_accrued);
    let (res, _) = env.close_slab();
    assert_custom(res, 71, "control: without the pool account the FEE_ONLY staker leg still wedges");
    assert_eq!(env.legs(), legs1, "the refused close moved nothing");
    // With the pool: the staker leg is orphaned -> protocol leg; Ok, not closed, no tokens move.
    let vault_before = env.token_amount(env.vault);
    env.close_slab_with_pool().expect("W-S1 re-book step");
    assert!(!env.market_closed());
    let legs2 = env.legs();
    assert_eq!(legs2.ins_withdrawn, legs2.ins_accrued, "staker leg re-booked");
    assert_eq!(legs2.protocol_accrued, legs1.protocol_accrued + ins_owed, "onto the protocol leg");
    assert_eq!(env.token_amount(env.vault), vault_before, "a re-book moves no tokens");
    // Owed total (accrued - withdrawn over the four legs) is unchanged by the re-book.
    let owed = |l: &Legs| {
        (l.protocol_accrued - l.protocol_withdrawn)
            + (l.lp_accrued - l.lp_withdrawn)
            + (l.ins_accrued - l.ins_withdrawn)
            + l.creator_owed()
    };
    assert_eq!(owed(&legs2), owed(&legs1), "only re-labelled");
    let _ = legs0;
    // The protocol claims it; then the close succeeds and burns nothing.
    let d = env.withdraw_protocol_fee().expect("tag 84 (re-booked staker leg)");
    let second = env.token_amount(d) as u128;
    assert_eq!(second, ins_owed);
    protocol_claimed += second;
    assert_eq!(env.token_amount(env.vault), 0);
    let (res, dest) = env.close_slab();
    res.expect("CloseSlab after every leg is claimed");
    assert!(env.market_closed());
    assert_eq!(env.mint_supply(), supply0, "nothing burned");
    assert_eq!(env.token_amount(dest), 0);
    assert_eq!(fees, protocol_claimed + creator_claimed, "conservation to the atom");
}

/// NEGATIVE CONTROLS for W-S1: the re-book fires ONLY for a validated pool that is owed
/// nothing. A FIRST_LOSS pool (owed the leg: tag 87 pays it) and a forged "pool" at the PDA
/// key owned by another program are both ignored: CloseSlab keeps refusing with 71 and no leg
/// moves; tag 87 still pays the FIRST_LOSS pool.
#[test]
fn ws1_first_loss_or_forged_pool_is_not_rebooked() {
    let (mut env, _fees) = terminal_empty_market_with_fees_in(Env::build(true, false));
    env.withdraw_protocol_fee().expect("tag 84");
    let creator_owed = env.legs().creator_owed();
    env.withdraw_creator_fee(creator_owed).expect("tag 90");
    // FIRST_LOSS pool passed to CloseSlab: no orphaning of the staker leg (the LP leg -> staker
    // fold is the pre-existing P1 step and may run first).
    env.close_slab_with_pool().expect("P1 step: LP leg onto the staker leg");
    assert!(!env.market_closed());
    let legs1 = env.legs();
    assert!(legs1.ins_accrued > legs1.ins_withdrawn, "FIRST_LOSS: the staker leg is still owed");
    let protocol1 = legs1.protocol_accrued;
    assert_custom(env.close_slab_with_pool(), 71, "FIRST_LOSS pool: the leg waits for tag 87");
    assert_eq!(env.legs().protocol_accrued, protocol1, "nothing re-booked to protocol");
    // Forged: same PDA key and bytes (FEE_ONLY) but owned by the system program.
    let mut a = env.svm.get_account(&env.pool_pda).unwrap();
    let real = a.clone();
    a.data[408] = 0;
    a.owner = solana_sdk::system_program::ID;
    env.svm.set_account(env.pool_pda, a).unwrap();
    assert_custom(env.close_slab_with_pool(), 71, "forged pool (wrong owner) ignored");
    assert_eq!(env.legs(), legs1);
    // Control: the real FIRST_LOSS pool is paid by tag 87, then the close proceeds.
    env.svm.set_account(env.pool_pda, real).unwrap();
    env.withdraw_to_stake().expect("tag 87 pays the FIRST_LOSS pool");
    let (res, _) = env.close_slab();
    res.expect("CloseSlab once the staker leg is paid");
    assert!(env.market_closed());
}

// ─────────────────────────────────────────────────────────────────────────────
// 8. S2 audit 2026-10-17 (fee routing): the dead-share-floor gate must not pre-empt the
//    orphaned-leg re-book. Every v2.2 market has an Earn (LP) vault, so its asset-0 long bucket
//    carries the permanent LP-vault sentinel; CloseSlab then returned 21 BEFORE the P1-W1 / W-S1
//    re-book ran, so a burned creator pot and a FEE_ONLY staker leg (both "orphaned", both
//    re-booked onto the protocol leg by design) stayed unclaimable for ever.
// ─────────────────────────────────────────────────────────────────────────────
impl Env {
    fn poke_max_market_slots(&mut self, n: u32) {
        let mut acct = self.svm.get_account(&self.market).unwrap();
        {
            let (_, group) = state::market_view_mut(&mut acct.data).unwrap();
            group.header.config.max_market_slots = percolator::V16PodU32::new(n);
        }
        self.svm.set_account(self.market, acct).unwrap();
    }
    /// Same stamp as test 4: asset 0's long bucket looks LP-vault-bound (the Earn dead-share floor).
    fn stamp_lp_vault_domain(&mut self) {
        let mut acct = self.svm.get_account(&self.market).unwrap();
        let market_id = state::read_market_trade_preflight(&acct.data, 0).unwrap().3;
        {
            let (_, group) = state::market_view_mut(&mut acct.data).unwrap();
            let b = &mut group.markets[0].engine.backing_long;
            b.status = 2; // Expired: the only non-Empty shape that validates with zero atoms
            b.market_id = percolator::V16PodU64::new(market_id);
            b.expiry_slot = percolator::V16PodU64::new(
                percolator_prog::constants::LP_VAULT_BACKING_EXPIRY_SLOT,
            );
        }
        self.svm.set_account(self.market, acct).unwrap();
    }
}

#[test]
fn s2_fee_only_staker_leg_rebooks_to_protocol_even_with_an_earn_vault_floor() {
    let mut e = Env::build(true, false);
    e.set_pool_risk_mode(0); // v5 RISK_MODE_FEE_ONLY
    let (mut env, _fees) = terminal_empty_market_with_fees_in(e);
    assert_custom(env.withdraw_to_stake(), 59, "tag 87 refuses a FEE_ONLY pool");
    let _ = env.withdraw_protocol_fee().expect("tag 84");
    let creator_owed = env.legs().creator_owed();
    let _ = env.withdraw_creator_fee(creator_owed).expect("tag 90");
    env.stamp_lp_vault_domain();
    let legs0 = env.legs();
    let ins_owed = legs0.ins_accrued - legs0.ins_withdrawn;
    assert!(ins_owed > 0, "the FEE_ONLY staker leg is owed");
    // BUG on base: Custom(21) here, the leg never moves.
    env.close_slab_with_pool()
        .expect("re-book step must run before the dead-share-floor refusal");
    let legs1 = env.legs();
    assert_eq!(legs1.ins_withdrawn, legs1.ins_accrued, "staker leg re-booked");
    assert_eq!(legs1.protocol_accrued, legs0.protocol_accrued + ins_owed, "onto the protocol leg");
    assert_eq!(legs1.lp_withdrawn, legs0.lp_withdrawn, "LP leg NOT folded: an LP vault is bound");
    // The protocol authority can now claim it (tag 84) ...
    let d = env.withdraw_protocol_fee().expect("tag 84 (re-booked staker leg)");
    assert_eq!(env.token_amount(d) as u128, ins_owed);
    // ... and the close itself is still refused by the permanent floor (unchanged by this fix).
    let (res, _) = env.close_slab();
    assert_custom(res, 21, "CloseSlab with the Earn dead-share floor present");
}

#[test]
fn s2_burned_creator_pot_rebooks_to_protocol_even_with_an_earn_vault_floor() {
    let (mut env, _fees) = terminal_empty_market_with_fees_in(Env::build(true, true));
    let legs0 = env.legs();
    let creator_owed = legs0.creator_owed();
    assert!(creator_owed > 0);
    assert_custom(
        env.withdraw_creator_fee(creator_owed).map(|_| ()),
        8,
        "tag 90 by the ex-admin after the burn",
    );
    env.stamp_lp_vault_domain();
    // BUG on base: Custom(21) here, the creator pot never moves.
    let (res, _) = env.close_slab();
    res.expect("re-book step must run before the dead-share-floor refusal");
    let legs1 = env.legs();
    assert_eq!(legs1.creator_owed(), 0, "creator pot re-booked");
    assert_eq!(legs1.protocol_accrued, legs0.protocol_accrued + creator_owed);
    let d = env.withdraw_protocol_fee().expect("tag 84");
    assert_eq!(env.token_amount(d) as u128, legs0.protocol_accrued + creator_owed);
    let (res, _) = env.close_slab();
    assert_custom(res, 21, "CloseSlab with the Earn dead-share floor present");
}

// ─────────────────────────────────────────────────────────────────────────────
// 9. afr3 NEW-1 (council round 2): every market is born with asset 0's insurance keys frozen to its stake
//    `vault_auth`. A MULTI-ASSET market can never get a stake pool (stake InitPool refuses it, 48), so before
//    afr3 the creator's tag-9 seed (deposited as `marketauth`) was locked for ever and CloseSlab refused with 21
//    while that budget remained. Exit: on a RESOLVED market whose derived stake pool is provably absent, the
//    signing `marketauth` settles asset 0's terminal insurance (tag 41) into its own token account.
// ─────────────────────────────────────────────────────────────────────────────
impl Env {
    fn max_market_slots(&self) -> u32 {
        let mut data = self.svm.get_account(&self.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        group.header.config.max_market_slots.get()
    }

    /// Wrapper tag 9 (TopUpInsurance, asset 0) signed by `who` from a fresh token account holding `amount`.
    fn top_up_insurance_as(&mut self, who: &Keypair, amount: u64, intent_id: u64) -> Result<(), TransactionError> {
        let source = self.new_token_account(who.pubkey(), amount);
        let data = self.svm.get_account(&self.market).unwrap().data;
        let market_id = state::read_market_trade_preflight(&data, 0).unwrap().3;
        let authority_epoch = self.authority_epoch(0);
        self.send(
            ProgInstruction::TopUpInsurance { market_id, intent_id, authority_epoch, amount: amount as u128 }.encode(),
            vec![
                AccountMeta::new(who.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(source, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(spl_token_classic_id(), false),
            ],
            &[who],
        )
    }

    /// A REAL stake InitPool (tag 0, v5 FEE_ONLY) signed by the creator (`marketauth`), with pre-allocated LP mint
    /// and stake vault token accounts (as the app's create flow does).
    fn real_stake_init_pool(&mut self) -> Result<(), TransactionError> {
        let (pool_pda, _) = Pubkey::find_program_address(&[b"stake_pool", self.market.as_ref()], &STAKE_ID);
        let (vault_auth, _) = Pubkey::find_program_address(&[b"vault_auth", pool_pda.as_ref()], &STAKE_ID);
        let lp_mint = Pubkey::new_unique();
        let stake_vault = Pubkey::new_unique();
        self.plant(lp_mint, vec![0u8; Mint::LEN], spl_token_classic_id());
        self.plant(stake_vault, vec![0u8; TokenAccount::LEN], spl_token_classic_id());
        let mut data = vec![0u8];
        data.extend_from_slice(&1_000u64.to_le_bytes()); // cooldown_slots
        data.extend_from_slice(&0u64.to_le_bytes()); // deposit_cap
        data.push(2); // v5 RISK_MODE_FEE_ONLY (InitPool data; legacy 0 is not creatable)
        data.extend_from_slice(&0u16.to_le_bytes()); // deploy_target_bps
        data.extend_from_slice(&0u16.to_le_bytes()); // liquid_buffer_bps
        data.extend_from_slice(&0u16.to_le_bytes()); // hysteresis_bps
        let admin = self.admin.insecure_clone();
        let payer = self.payer.insecure_clone();
        let ix = Instruction {
            program_id: STAKE_ID,
            accounts: vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(pool_pda, false),
                AccountMeta::new(lp_mint, false),
                AccountMeta::new(stake_vault, false),
                AccountMeta::new_readonly(vault_auth, false),
                AccountMeta::new_readonly(self.mint, false),
                AccountMeta::new_readonly(PERCOLATOR_MAINNET, false),
                AccountMeta::new_readonly(spl_token_classic_id(), false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(solana_sdk::sysvar::rent::ID, false),
            ],
            data,
        };
        send_ixs(&mut self.svm, &payer, vec![ix], &[&admin])
    }

    /// Wrapper tag 41 (terminal WithdrawInsurance) naming `authority` ([0], signer iff `signed`) as the payee, into
    /// a fresh token account owned by `authority`. `pass_pool`: append the market's derived stake pool address at
    /// [6] (read-only). Returns the destination.
    fn terminal_withdraw_insurance(
        &mut self,
        authority: &Keypair,
        signed: bool,
        amount: u128,
        pass_pool: bool,
    ) -> (Result<(), TransactionError>, Pubkey) {
        let dest = self.new_token_account(authority.pubkey(), 0);
        let mut metas = vec![
            AccountMeta::new_readonly(authority.pubkey(), signed),
            AccountMeta::new(self.market, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(self.vault, false),
            AccountMeta::new_readonly(self.vault_authority, false),
            AccountMeta::new_readonly(spl_token_classic_id(), false),
        ];
        if pass_pool {
            metas.push(AccountMeta::new_readonly(self.pool_pda, false));
        }
        let signers: Vec<&Keypair> = if signed { vec![authority] } else { vec![] };
        self.svm.expire_blockhash();
        (self.send(ProgInstruction::WithdrawInsurance { amount }.encode(), metas, &signers), dest)
    }

    /// CloseSlab WITHOUT the derived pool address (the "pool address not passed" case).
    fn close_slab_without_pool(&mut self) -> Result<(), TransactionError> {
        let admin = self.admin.insecure_clone();
        let dest = self.new_token_account(admin.pubkey(), 0);
        let authority_epoch = self.authority_epoch(0);
        self.send(
            ProgInstruction::CloseSlab { authority_epoch }.encode(),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new(dest, false),
                AccountMeta::new_readonly(spl_token_classic_id(), false),
                AccountMeta::new(self.mint, false),
            ],
            &[&admin],
        )
    }
}

/// THE NEW-1 case, end to end on chain: a multi-asset market (2 slots from InitMarket) is born frozen to its
/// stake vault_auth; the creator seeds 6,000 as `marketauth`; stake InitPool refuses the market (48) so no pool can
/// ever exist; the market resolves. CloseSlab refuses with 21 while the seed is budgeted. Strangers, an unsigned
/// call and a call without the pool address cannot move it. The signing creator, with the (empty) pool address,
/// settles the whole budget into its own token account, and then CloseSlab closes the market, burning nothing.
#[test]
fn afr3_new1_multi_asset_no_pool_creator_seed_escapes_then_close_slab_closes() {
    const SEED: u64 = 6_000;
    let mut env = Env::build(false, false);
    assert_eq!(env.max_market_slots(), 2, "vacuity: a multi-asset market");
    let admin = env.admin.insecure_clone();
    let (ins0, vault0) = env.header_insurance_vault();
    env.top_up_insurance_as(&admin, SEED, 1).expect("creator seed as marketauth (tag 9)");
    assert_eq!(env.header_insurance_vault(), (ins0 + SEED as u128, vault0 + SEED as u128));
    assert_custom(env.real_stake_init_pool(), 48, "stake InitPool on a multi-asset market (MultiAssetMarketNotSupported)");
    assert!(env.svm.get_account(&env.pool_pda).map_or(true, |a| a.data.is_empty()), "no pool exists");
    env.resolve();
    let supply0 = env.mint_supply();

    // Stuck before the escape: the seed is budgeted, so CloseSlab refuses (21) whatever the tail.
    let (res, _) = env.close_slab();
    assert_custom(res, 21, "CloseSlab while the creator seed is budgeted");
    assert!(!env.market_closed());

    // Negative controls: none of these moves a single atom.
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let (res, _) = env.terminal_withdraw_insurance(&stranger, true, SEED as u128, true);
    assert!(res.is_err(), "a stranger cannot take the no-pool seed");
    let (res, _) = env.terminal_withdraw_insurance(&admin, false, SEED as u128, true);
    assert!(res.is_err(), "the escape needs the creator's signature");
    let (res, _) = env.terminal_withdraw_insurance(&admin, true, SEED as u128, false);
    assert!(res.is_err(), "without the pool address nothing proves that no pool exists");
    let (res, _) = env.terminal_withdraw_insurance(&admin, true, SEED as u128 + 1, true);
    assert!(res.is_err(), "no more than the asset-0 budget");
    assert_eq!(env.header_insurance_vault(), (ins0 + SEED as u128, vault0 + SEED as u128));

    // The escape: the signing marketauth, pool provably absent, on a resolved market.
    let (res, dest) = env.terminal_withdraw_insurance(&admin, true, SEED as u128, true);
    res.expect("no-pool creator escape (tag 41 as marketauth)");
    assert_eq!(env.token_amount(dest), SEED, "the creator's seed came back to the creator");
    assert_eq!(env.header_insurance_vault(), (ins0, vault0));
    let p = env.asset0_profile();
    let (pool, _) = Pubkey::find_program_address(&[b"stake_pool", env.market.as_ref()], &STAKE_ID);
    let va = Pubkey::find_program_address(&[b"vault_auth", pool.as_ref()], &STAKE_ID).0;
    assert_eq!((p.insurance_authority, p.insurance_operator), (va.to_bytes(), va.to_bytes()), "keys never moved");
    assert!(p._padding0[1] & 0x10 != 0, "still FROZEN");

    // CloseSlab now closes (it may first take a re-book step).
    for _ in 0..3 {
        if env.market_closed() {
            break;
        }
        let (res, _) = env.close_slab();
        res.expect("CloseSlab after the escape");
    }
    assert!(env.market_closed(), "the slab closed");
    assert_eq!(env.mint_supply(), supply0, "nothing burned");
}

/// The escape needs a PROVABLY absent pool: with a real stake-owned pool at the derived address (here planted and
/// bound, the creator still `marketauth`), the creator cannot settle asset 0's insurance to itself.
#[test]
fn afr3_new1_escape_refused_when_the_stake_pool_exists() {
    let mut env = Env::build(true, false);
    let admin = env.admin.insecure_clone();
    let (ins0, vault0) = env.header_insurance_vault();
    env.top_up_insurance_as(&admin, 5_000, 1).expect("creator top-up as marketauth");
    env.resolve();
    let (res, _) = env.terminal_withdraw_insurance(&admin, true, 5_000, true);
    assert!(res.is_err(), "a stake pool exists: asset 0's insurance belongs to it");
    assert_eq!(env.header_insurance_vault(), (ins0 + 5_000, vault0 + 5_000));
}

/// The escape is terminal-only: on a LIVE market the creator cannot pull the seed back (tag 41 is Resolved-only).
#[test]
fn afr3_new1_escape_refused_while_live() {
    let mut env = Env::build(false, false);
    let admin = env.admin.insecure_clone();
    env.top_up_insurance_as(&admin, 5_000, 1).expect("creator top-up");
    let (ins, vault) = env.header_insurance_vault();
    let (res, _) = env.terminal_withdraw_insurance(&admin, true, 5_000, true);
    assert!(res.is_err(), "Live market");
    assert_eq!(env.header_insurance_vault(), (ins, vault));
}

/// Round-2 gap: CloseSlab on a no-pool market WITHOUT the pool address does not re-book the staker leg (nothing
/// proves that no pool exists), so the leg stays owed (71); WITH the address it is re-booked.
#[test]
fn afr3_close_slab_no_pool_without_pool_address_keeps_staker_leg() {
    let (mut env, _fees) = terminal_empty_market_with_fees_in(Env::build(false, false));
    let legs0 = env.legs();
    assert!(legs0.ins_accrued > legs0.ins_withdrawn, "vacuity: a staker leg is owed");
    env.withdraw_protocol_fee().expect("tag 84");
    env.withdraw_creator_fee(legs0.creator_owed()).expect("tag 90");
    // The first call may take the LP re-book step (Ok, not closed); the staker leg still wedges it (71).
    let r = env.close_slab_without_pool();
    let r = if r.is_ok() { env.close_slab_without_pool() } else { r };
    assert_custom(r, 71, "CloseSlab without the pool address");
    assert!(!env.market_closed());
    let legs1 = env.legs();
    assert!(legs1.ins_withdrawn < legs1.ins_accrued, "staker leg not re-booked without the pool address");
    let (res, _) = env.close_slab();
    res.expect("with the pool address: re-book step");
    let legs2 = env.legs();
    assert_eq!(legs2.ins_withdrawn, legs2.ins_accrued, "staker leg re-booked");
}

// ─────────────────────────────────────────────────────────────────────────────
// afr4 (authfreeze council round 3, vetoes V1 = V2, Risk + Attacker): a THIRD PARTY must not be able to settle
// asset 0's terminal insurance UNSIGNED to the module key (the stake `vault_auth`), paying a `vault_auth`-owned token
// account it opened. On a no-pool market nobody can ever sign for that account: the creator's escape then fails (21)
// and CloseSlab closes with the seed stranded outside the slab. Lean d5d3ee75 Op 9 `requireSigner insAuth`
// (Program.lean:1188); the module signs its own tag 41 via invoke_signed (stake cpi.rs `cpi_withdraw_insurance_*`).
// Fix: tag 41 naming the module key requires that key's signature (ExpectedSigner, 6).
// ─────────────────────────────────────────────────────────────────────────────
const AFR4_EXPECTED_SIGNER: u32 = 6;

impl Env {
    fn afr4_module_key(&self) -> Pubkey {
        let (pool, _) = Pubkey::find_program_address(&[b"stake_pool", self.market.as_ref()], &STAKE_ID);
        Pubkey::find_program_address(&[b"vault_auth", pool.as_ref()], &STAKE_ID).0
    }

    /// Unsigned tag 41 naming the module key ([0], NOT signing) with `dest` (a `vault_auth`-owned token account).
    fn afr4_unsigned_module_settle_ix(&self, dest: Pubkey, amount: u128) -> Instruction {
        Instruction {
            program_id: PERCOLATOR_MAINNET,
            accounts: vec![
                AccountMeta::new_readonly(self.afr4_module_key(), false),
                AccountMeta::new(self.market, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token_classic_id(), false),
            ],
            data: ProgInstruction::WithdrawInsurance { amount }.encode(),
        }
    }

    /// A griefer (fresh fee payer, no other signer) sends `ixs`.
    fn afr4_send_as_griefer(&mut self, ixs: Vec<Instruction>) -> Result<(), TransactionError> {
        let griefer = Keypair::new();
        self.svm.airdrop(&griefer.pubkey(), 1_000_000_000).unwrap();
        self.svm.expire_blockhash();
        send_ixs(&mut self.svm, &griefer, ixs, &[])
    }

    /// Real ConfigurePermissionlessResolve (marketauth-signed) with the minimum stale window.
    fn afr4_configure_stale_resolve(&mut self) -> u64 {
        let stale = percolator_prog::constants::MIN_PERMISSIONLESS_RESOLVE_STALE_SLOTS;
        let data = self.svm.get_account(&self.market).unwrap().data;
        let policy_sequence = state::read_asset_control_sequences(&data, 0).unwrap().permissionless_resolve + 1;
        let fr = state::read_asset_generation_frontier(&data).unwrap();
        let admin = self.admin.insecure_clone();
        self.send(
            ProgInstruction::ConfigurePermissionlessResolve {
                asset_generation_frontier: fr,
                stale_slots: stale,
                force_close_delay_slots: 1,
                policy_sequence,
            }
            .encode(),
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(self.market, false)],
            &[&admin],
        )
        .expect("ConfigurePermissionlessResolve");
        stale
    }

    fn afr4_close_until_closed(&mut self) {
        for _ in 0..3 {
            if self.market_closed() {
                break;
            }
            let (res, _) = self.close_slab();
            res.expect("CloseSlab");
        }
        assert!(self.market_closed(), "the slab closed");
    }
}

/// Port of Risk `risk_r3_third_party_parks_no_pool_seed_under_vault_auth` + Attacker
/// `zz_attacker_unsigned_settle_to_module_key_strands_no_pool_seed` (multi-asset, InitPool 48 for ever). After the fix
/// the griefer's unsigned settle is refused with ExpectedSigner, nothing moves, and the creator's exit still works end
/// to end: escape -> CloseSlab closes -> the creator holds the whole seed.
#[test]
fn afr4_multi_asset_unsigned_module_key_settle_refused_creator_exit_still_works() {
    const SEED: u64 = 6_000;
    let mut env = Env::build(false, false);
    assert_eq!(env.max_market_slots(), 2, "vacuity: a multi-asset market");
    let admin = env.admin.insecure_clone();
    let (ins0, vault0) = env.header_insurance_vault();
    env.top_up_insurance_as(&admin, SEED, 1).expect("creator seed as marketauth (tag 9)");
    assert_custom(env.real_stake_init_pool(), 48, "stake InitPool refused on multi-asset");
    env.resolve();
    let va = env.afr4_module_key();
    assert_eq!(env.asset0_profile().insurance_authority, va.to_bytes(), "vacuity: asset 0 is born bound to va");
    let park = env.new_token_account(va, 0);
    let ix = env.afr4_unsigned_module_settle_ix(park, SEED as u128);
    let r = env.afr4_send_as_griefer(vec![ix]);
    eprintln!("AFR4 griefer unsigned settle to vault_auth: {:?}", r);
    assert_custom(r, AFR4_EXPECTED_SIGNER, "unsigned tag 41 naming the module key");
    assert_eq!(env.token_amount(park), 0, "nothing parked under vault_auth");
    assert_eq!(env.header_insurance_vault(), (ins0 + SEED as u128, vault0 + SEED as u128), "nothing moved");
    // Also refused for a partial amount and for amount = 1 (no griefing lever at all).
    for amt in [1u128, SEED as u128 - 1] {
        let ix = env.afr4_unsigned_module_settle_ix(park, amt);
        assert_custom(env.afr4_send_as_griefer(vec![ix]), AFR4_EXPECTED_SIGNER, "unsigned partial");
    }
    // The creator's exit, end to end.
    let (res, dest) = env.terminal_withdraw_insurance(&admin, true, SEED as u128, true);
    res.expect("creator no-pool escape after the refused grief");
    assert_eq!(env.token_amount(dest), SEED, "the creator holds the whole seed");
    env.afr4_close_until_closed();
    assert_eq!(env.token_amount(park), 0);
}

/// Same, with the griefer resolving the market PERMISSIONLESSLY in the same transaction as the settle (so the creator
/// cannot race it): [ResolveStalePermissionless, unsigned tag 41 naming the module key]. The whole tx is refused; the
/// market then resolves on its own and the creator exits.
#[test]
fn afr4_stale_resolve_and_unsigned_module_settle_in_one_tx_refused() {
    const SEED: u64 = 5_000;
    let mut env = Env::build(false, false);
    let admin = env.admin.insecure_clone();
    env.top_up_insurance_as(&admin, SEED, 1).expect("creator seed");
    let stale = env.afr4_configure_stale_resolve();
    let now = env.svm.get_sysvar::<solana_sdk::clock::Clock>().slot + stale + 10;
    env.svm.warp_to_slot(now);
    let va = env.afr4_module_key();
    let park = env.new_token_account(va, 0);
    let resolve_ix = Instruction {
        program_id: PERCOLATOR_MAINNET,
        accounts: vec![AccountMeta::new(env.market, false)],
        data: ProgInstruction::ResolveStalePermissionless { now_slot: now }.encode(),
    };
    let settle_ix = env.afr4_unsigned_module_settle_ix(park, SEED as u128);
    let r = env.afr4_send_as_griefer(vec![resolve_ix.clone(), settle_ix]);
    eprintln!("AFR4 griefer [stale resolve + unsigned settle] one tx: {:?}", r);
    match &r {
        // `send_ixs` prepends heap + CU budget (ixs 0, 1): the resolve is ix 2, the settle ix 3.
        Err(TransactionError::InstructionError(3, solana_sdk::instruction::InstructionError::Custom(c))) => {
            assert_eq!(*c, AFR4_EXPECTED_SIGNER, "the settle (ix 3) is what fails")
        }
        other => panic!("expected the settle (ix 3) to fail with Custom(6), got {other:?}"),
    }
    assert_eq!(env.token_amount(park), 0);
    // Vacuity: the resolve alone works (so the grief tx failed only on the settle), then the creator exits.
    env.afr4_send_as_griefer(vec![resolve_ix]).expect("permissionless stale resolve alone");
    let (mode, _, _) = env.header_mode_ctot_count();
    assert_eq!(mode, 1, "resolved");
    let (res, dest) = env.terminal_withdraw_insurance(&admin, true, SEED as u128, true);
    res.expect("creator escape");
    assert_eq!(env.token_amount(dest), SEED);
    env.afr4_close_until_closed();
}

/// Defence in depth for the POOLED case: even when the stake pool exists (planted + bound), an unsigned tag 41 naming
/// the module key into a stray `vault_auth`-owned account is refused. The module's own payout comes only from stake
/// tag 29's signed CPI into the pool vault.
#[test]
fn afr4_unsigned_module_key_settle_refused_when_pool_exists() {
    let mut env = Env::build(true, false);
    let admin = env.admin.insecure_clone();
    env.top_up_insurance_as(&admin, 5_000, 1).expect("top-up");
    env.resolve();
    let (ins, vault) = env.header_insurance_vault();
    let va = env.afr4_module_key();
    let stray = env.new_token_account(va, 0);
    let ix = env.afr4_unsigned_module_settle_ix(stray, ins);
    assert_custom(env.afr4_send_as_griefer(vec![ix]), AFR4_EXPECTED_SIGNER, "unsigned module settle, pool exists");
    let ix = env.afr4_unsigned_module_settle_ix(env.stake_vault, ins);
    assert_custom(env.afr4_send_as_griefer(vec![ix]), AFR4_EXPECTED_SIGNER, "unsigned module settle into the stake vault");
    assert_eq!(env.header_insurance_vault(), (ins, vault));
}

// ─────────────────────────────────────────────────────────────────────────────
// testgaps-1207 (#819): the no-pool escape's repeat / partial path and a lamport-griefed pool
// address. The afr3 tests above take the whole seed in one call; nothing pinned that two partial
// escapes sum exactly to the budget (no double count, no over-draw on a repeat), nor that a third
// party sending lamports to the derived pool address (which anyone can do; it stays system-owned
// and empty) cannot block the creator's exit.
// ─────────────────────────────────────────────────────────────────────────────

/// Partial then repeated escapes: 2_000 + 4_000 of a 6_000 seed both land into the creator's own
/// accounts; a third call for even 1 atom is refused and moves nothing; CloseSlab then closes.
#[test]
fn tg_afr3_escape_partial_then_repeat_sums_exactly_to_the_budget() {
    const SEED: u64 = 6_000;
    let mut env = Env::build(false, false);
    let admin = env.admin.insecure_clone();
    let (ins0, vault0) = env.header_insurance_vault();
    env.top_up_insurance_as(&admin, SEED, 1).expect("creator seed as marketauth (tag 9)");
    assert_custom(env.real_stake_init_pool(), 48, "no pool can exist on a multi-asset market");
    env.resolve();

    let (res, d1) = env.terminal_withdraw_insurance(&admin, true, 2_000, true);
    res.expect("first partial escape");
    assert_eq!(env.token_amount(d1), 2_000);
    assert_eq!(env.header_insurance_vault(), (ins0 + 4_000, vault0 + 4_000));

    let (res, _) = env.terminal_withdraw_insurance(&admin, true, 4_001, true);
    // Over the remaining budget: tag 41's `amount > available_insurance` gate (EngineLockActive).
    assert_custom(res, 21, "the remaining budget is 4_000");
    assert_eq!(env.header_insurance_vault(), (ins0 + 4_000, vault0 + 4_000));

    let (res, d2) = env.terminal_withdraw_insurance(&admin, true, 4_000, true);
    res.expect("second partial escape takes the rest");
    assert_eq!(env.token_amount(d2), 4_000);
    assert_eq!(env.header_insurance_vault(), (ins0, vault0), "exactly the seed left, no more");

    let (res, _) = env.terminal_withdraw_insurance(&admin, true, 1, true);
    assert_custom(res, 21, "a repeat after the budget is spent is refused");
    assert_eq!(env.header_insurance_vault(), (ins0, vault0));
    env.afr4_close_until_closed();
}

/// Anyone can fund the derived (never-created) stake pool address with lamports. It stays
/// system-owned with empty data, so it is still provably NOT a pool: the creator's escape still
/// opens and takes the whole seed.
#[test]
fn tg_afr3_lamports_sent_to_pool_address_do_not_block_the_escape() {
    const SEED: u64 = 5_000;
    let mut env = Env::build(false, false);
    let admin = env.admin.insecure_clone();
    let (ins0, vault0) = env.header_insurance_vault();
    env.top_up_insurance_as(&admin, SEED, 1).expect("creator seed");
    assert_custom(env.real_stake_init_pool(), 48, "no pool can exist on a multi-asset market");
    env.resolve();
    let pool = env.pool_pda;
    env.svm.airdrop(&pool, 5_000_000).unwrap();
    let acc = env.svm.get_account(&pool).expect("griefer-funded pool address exists");
    assert!(acc.data.is_empty() && acc.owner == solana_sdk::system_program::ID, "vacuity: funded, empty, system-owned");

    let (res, dest) = env.terminal_withdraw_insurance(&admin, true, SEED as u128, true);
    res.expect("escape still opens on a lamport-funded pool address");
    assert_eq!(env.token_amount(dest), SEED);
    assert_eq!(env.header_insurance_vault(), (ins0, vault0));
}
