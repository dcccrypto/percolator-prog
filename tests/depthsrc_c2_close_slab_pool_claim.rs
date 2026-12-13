#![cfg(not(kani))]
//! gaudit oracle-C-2: CloseSlab (tag 13) does not look at the DepthSourceV22 pin or the PoolClaimV22
//! `["pool_claim", P]` claim. Before the fix, SetDepthSource CLEAR on the 16-byte tombstone failed Custom(5)
//! (`depth_source_mark_market` -> `market_view_mut` length check rolled the claim release back), so no market could
//! ever pin pool P again (Custom(129)), and the pin PDA's rent stayed stranded even when CLEAR ran before the close.
//! Now CLEAR on a tombstone releases the claim and closes the pin PDA, rent to the upgrade authority (its payer).
//! Harness from the gaudit finder (oracle/candidates/C-2), assertions flipped to the fixed behaviour.

use litesvm::LiteSVM;
use percolator_prog::{
    beta_gate_v22 as bg,
    constants,
    ix::{InitMarketPhase4, Instruction as ProgInstruction},
    state,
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
use std::str::FromStr;

const CHILL_POOL: &str = "35TqQMeiRwEbK6FR5qiPwastuAAvo32VjnULJpxVSxUK";
const CHILL_BASE_VAULT: &str = "3QYT2XGvYdEvE77CfQxefYdczPqEh3N9Nzjj2iZa7Y3s";
const CHILL_QUOTE_VAULT: &str = "HcjVRqzrZnBZ2nSZcqqo88A37BPAMXo2cGLSNWDFgSkV";
const CHILL_MINT: &str = "GkyPYa7NnCFbduLknCfBfP7p8564X1VZhwZYJ6CZpump";
const WSOL_MINT: &str = "So11111111111111111111111111111111111111112";

const SWORD_POOL: &str = "8ewuF2o8ACro7fqWepZ3tKhkbBjndZU4Ldk9scRPw83d";
const SWORD_BASE_VAULT: &str = "7ZYdwpNFTwnyNruJXxiMkjELBm5PTacRSaVgymrmVQaJ";
const SWORD_QUOTE_VAULT: &str = "DGp73iXvD9iTPDSUQUfXdLhL979csERXDcVDi23NxCW";
const SWORD_MINT: &str = "5tCju6YNxHq5zrA6tGndr6F7TK42mpUFmeE31cSFpump";

const MARK: u64 = 10_000_000;
const ENGINE_IMR: u64 = 1_000;

#[derive(Clone, Copy)]
struct PoolKeys {
    pool: Pubkey,
    base_vault: Pubkey,
    quote_vault: Pubkey,
    base_mint: Pubkey,
    quote_mint: Pubkey,
}

fn pk(s: &str) -> Pubkey {
    Pubkey::from_str(s).unwrap()
}

fn chill() -> PoolKeys {
    PoolKeys {
        pool: pk(CHILL_POOL),
        base_vault: pk(CHILL_BASE_VAULT),
        quote_vault: pk(CHILL_QUOTE_VAULT),
        base_mint: pk(CHILL_MINT),
        quote_mint: pk(WSOL_MINT),
    }
}

fn sword() -> PoolKeys {
    PoolKeys {
        pool: pk(SWORD_POOL),
        base_vault: pk(SWORD_BASE_VAULT),
        quote_vault: pk(SWORD_QUOTE_VAULT),
        base_mint: pk(SWORD_MINT),
        quote_mint: pk(WSOL_MINT),
    }
}

fn seeded_keypair(tag: u8) -> Keypair {
    solana_sdk::signer::keypair::keypair_from_seed(&[tag; 32]).unwrap()
}

fn b64(s: &str) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let v = A.iter().position(|x| *x == c).expect("base64") as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    out
}

fn fixture(key: &str) -> Account {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/depth_src");
    let path = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.file_name().unwrap().to_str().unwrap().ends_with(&format!("__{key}.json")))
        .unwrap_or_else(|| panic!("missing depth_src fixture for {key}"));
    let text = std::fs::read_to_string(&path).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let a = &v["account"];
    let data = b64(a["data"][0].as_str().unwrap());
    Account {
        lamports: a["lamports"].as_u64().unwrap(),
        data,
        owner: pk(a["owner"].as_str().unwrap()),
        executable: false,
        rent_epoch: 0,
    }
}

fn mint_data(decimals: u8) -> Vec<u8> {
    let mut b = vec![0u8; Mint::LEN];
    Mint {
        mint_authority: COption::None,
        supply: 0,
        decimals,
        is_initialized: true,
        freeze_authority: COption::None,
    }
    .pack_into_slice(&mut b);
    b
}

fn token_data(mint: Pubkey, owner: Pubkey, amount: u64) -> Vec<u8> {
    let mut b = vec![0u8; TokenAccount::LEN];
    TokenAccount {
        mint,
        owner,
        amount,
        delegate: COption::None,
        state: AccountState::Initialized,
        is_native: COption::None,
        delegated_amount: 0,
        close_authority: COption::None,
    }
    .pack_into_slice(&mut b);
    b
}

fn canonical_vault_ata(vault_authority: &Pubkey, mint: &Pubkey) -> Pubkey {
    let ata_prog = pk("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
    Pubkey::find_program_address(
        &[vault_authority.as_ref(), spl_token::ID.as_ref(), mint.as_ref()],
        &ata_prog,
    )
    .0
}

fn devnet_so_path() -> PathBuf {
    if let Some(p) = std::env::var_os("GAUDIT_DEVNET_SO") {
        return p.into();
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/deploy/percolator_prog.so")
}

fn beta_gate_so_path() -> PathBuf {
    if let Some(p) = std::env::var_os("GAUDIT_BETA_GATE_SO") {
        return p.into();
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/deploy/percolator_prog_beta_gate.so")
}

struct MarketCtx {
    market: Pubkey,
    vault: Pubkey,
    vault_authority: Pubkey,
    admin_dest_ata: Pubkey,
}

struct Harness {
    svm: LiteSVM,
    program_id: Pubkey,
    payer: Keypair,
    creator: Keypair,
    ua: Keypair,
    program_data: Pubkey,
    collateral: Pubkey,
    slot: u64,
    beta_gate: bool,
}

impl Harness {
    fn new(so_path: PathBuf, beta_gate: bool) -> Self {
        let mut svm = LiteSVM::new();
        let program_id = percolator_prog::id();
        svm.add_program(program_id, &std::fs::read(&so_path).unwrap_or_else(|e| panic!("read {so_path:?}: {e}")));
        let payer = seeded_keypair(1);
        let creator = seeded_keypair(2);
        let ua = seeded_keypair(3);
        for k in [&payer, &creator, &ua] {
            svm.airdrop(&k.pubkey(), 100_000_000_000).unwrap();
        }
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/depth_src");
        for e in std::fs::read_dir(dir).unwrap() {
            let name = e.unwrap().file_name().into_string().unwrap();
            let key = name.rsplit("__").next().unwrap().trim_end_matches(".json").to_string();
            svm.set_account(pk(&key), fixture(&key)).unwrap();
        }
        let collateral = Pubkey::new_from_array([0x12; 32]);
        svm.set_account(
            collateral,
            Account {
                lamports: 1_000_000_000,
                data: mint_data(6),
                owner: spl_token::ID,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        let program_data = Pubkey::find_program_address(
            &[program_id.as_ref()],
            &solana_sdk::bpf_loader_upgradeable::id(),
        )
        .0;
        let mut pd = vec![0u8; 45];
        pd[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd[12] = 1;
        pd[13..45].copy_from_slice(ua.pubkey().as_ref());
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
        svm.warp_to_slot(1);
        let mut h = Self {
            svm,
            program_id,
            payer,
            creator,
            ua,
            program_data,
            collateral,
            slot: 1,
            beta_gate,
        };
        if beta_gate {
            h.setup_beta_gate();
        }
        h
    }

    fn warp(&mut self, delta: u64) {
        self.slot += delta;
        self.svm.warp_to_slot(self.slot);
    }

    fn send(
        &mut self,
        ix: ProgInstruction,
        accounts: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<(u64, Vec<String>), (String, Vec<String>)> {
        let mut all = vec![&self.payer];
        all.extend_from_slice(signers);
        let ixs = vec![
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            Instruction {
                program_id: self.program_id,
                accounts,
                data: ix.encode(),
            },
        ];
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &ixs,
            Some(&self.payer.pubkey()),
            &all,
            self.svm.latest_blockhash(),
        );
        match self.svm.send_transaction(tx) {
            Ok(m) => Ok((m.compute_units_consumed, m.logs)),
            Err(e) => Err((format!("{:?}", e.err), e.meta.logs)),
        }
    }

    fn gate_pda(&self) -> Pubkey {
        Pubkey::find_program_address(&[bg::GATE_SEED], &self.program_id).0
    }

    fn beta_creator_pda(&self, wallet: &Pubkey) -> Pubkey {
        Pubkey::find_program_address(&[bg::CREATOR_SEED, wallet.as_ref()], &self.program_id).0
    }

    fn beta_market_pda(&self, market: &Pubkey) -> Pubkey {
        Pubkey::find_program_address(&[bg::MARKET_SEED, market.as_ref()], &self.program_id).0
    }

    fn setup_beta_gate(&mut self) {
        let ua = self.ua.insecure_clone();
        self.send(
            ProgInstruction::BetaGate {
                op: bg::OP_INIT,
                admin: ua.pubkey().to_bytes(),
                allowlist_authority: ua.pubkey().to_bytes(),
                guardian: ua.pubkey().to_bytes(),
                flags: 0,
                market_tvl_cap_atoms: 1_000_000_000_000,
                default_wallet_cap_atoms: 1_000_000_000_000,
                max_open_oracle_age_slots: 150,
            },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(self.program_data, false),
                AccountMeta::new(self.gate_pda(), false),
                AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
            ],
            &[&ua],
        )
        .expect("beta gate init");

        let mut mints = [[0u8; 32]; bg::MAX_COLLATERAL_MINTS];
        mints[0] = self.collateral.to_bytes();
        let rules = bg::LaunchRules {
            collateral_decimals: 6,
            mark_pusher: ua.pubkey().to_bytes(),
            collateral_mint_count: 1,
            collateral_mints: mints,
            bond_treasury: ua.pubkey().to_bytes(),
            max_markets_per_creator: 4,
            ..bg::LaunchRules::default()
        };
        self.send(
            ProgInstruction::BetaGateSetLaunch { rules: Box::new(rules) },
            vec![
                AccountMeta::new_readonly(ua.pubkey(), true),
                AccountMeta::new(self.gate_pda(), false),
            ],
            &[&ua],
        )
        .expect("beta gate set launch");

        let creator_key = self.creator.pubkey();
        let entry_pda = Pubkey::find_program_address(
            &[bg::ENTRY_SEED, creator_key.as_ref()],
            &self.program_id,
        )
        .0;
        self.send(
            ProgInstruction::BetaAllowlist {
                wallet: creator_key.to_bytes(),
                allowed: 1,
                cap_atoms: 0,
            },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(self.gate_pda(), false),
                AccountMeta::new(entry_pda, false),
                AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
            ],
            &[&ua],
        )
        .expect("allowlist creator");
    }

    fn init_market(&mut self, seed_tag: u8) -> MarketCtx {
        let market_kp = seeded_keypair(seed_tag);
        let market = market_kp.pubkey();
        let vault_authority =
            Pubkey::find_program_address(&[b"vault", market.as_ref()], &self.program_id).0;
        let vault = canonical_vault_ata(&vault_authority, &self.collateral);
        let admin_dest_ata = Pubkey::new_unique();
        let acct = |data: Vec<u8>, owner: Pubkey| Account {
            lamports: 1_000_000_000,
            data,
            owner,
            executable: false,
            rent_epoch: 0,
        };
        self.svm
            .set_account(vault, acct(token_data(self.collateral, vault_authority, 0), spl_token::ID))
            .unwrap();
        self.svm
            .set_account(
                admin_dest_ata,
                acct(token_data(self.collateral, self.creator.pubkey(), 0), spl_token::ID),
            )
            .unwrap();
        self.svm
            .set_account(
                market,
                acct(vec![0u8; state::market_account_len_for_capacity(1).unwrap()], self.program_id),
            )
            .unwrap();

        let base = ProgInstruction::InitMarket {
            max_portfolio_assets: 1,
            h_min: 0,
            h_max: 10,
            initial_price: MARK,
            min_nonzero_mm_req: 10,
            min_nonzero_im_req: 20,
            maintenance_margin_bps: bg::BUILD_MIN_MAINTENANCE_MARGIN_BPS.max(500),
            initial_margin_bps: bg::BUILD_MIN_INITIAL_MARGIN_BPS.max(ENGINE_IMR),
            max_trading_fee_bps: bg::BUILD_MAX_TRADING_FEE_BPS.min(500),
            // D10 / D13: net base fee >= 30 bps (45 * 0.68 = 30.6 bps)
            trade_fee_base_bps: 45,
            liquidation_fee_bps: 100,
            liquidation_fee_cap: 1_000_000_000_000_000,
            min_liquidation_abs: 0,
            max_price_move_bps_per_slot: 4,
            max_accrual_dt_slots: 1,
            max_abs_funding_e9_per_slot: 1,
            min_funding_lifetime_slots: 1,
            max_account_b_settlement_chunks: 1,
            max_bankrupt_close_chunks: 1,
            max_bankrupt_close_lifetime_slots: 1_000_000,
            maintenance_fee_per_slot: 0,
        };
        let init = ProgInstruction::InitMarketV22 {
            market: Box::new(base),
            growth_r_gap_bps: 0,
            growth_l_launch_x100: 1_000,
            lot_exp: 4,
            phase4: InitMarketPhase4 {
                rent_max_e9_per_slot: 23,
                rent_kink_bps: 5_000,
                band_bps: 100,
                band_max_epoch_slots: 600,
                band_max_pin_slots: 9_000,
                band_min_leg_notional: 10_000_000,
            },
        };
        let creator = self.creator.insecure_clone();
        let mut metas = vec![
            AccountMeta::new(creator.pubkey(), true),
            AccountMeta::new(market, true),
            AccountMeta::new_readonly(self.collateral, false),
        ];
        if self.beta_gate {
            metas.push(AccountMeta::new(self.gate_pda(), false));
            metas.push(AccountMeta::new(self.beta_creator_pda(&creator.pubkey()), false));
            metas.push(AccountMeta::new(self.beta_market_pda(&market), false));
            metas.push(AccountMeta::new_readonly(solana_sdk::system_program::id(), false));
        }
        self.send(init, metas, &[&creator, &market_kp]).expect("init market");

        let seq = self.oracle_seq(&market) + 1;
        self.send(
            ProgInstruction::ConfigureAuthMark {
                market_id: 1,
                asset_index: 0,
                now_slot: self.slot,
                initial_mark_e6: MARK,
                observation_sequence: seq,
            },
            vec![
                AccountMeta::new(creator.pubkey(), true),
                AccountMeta::new(market, false),
            ],
            &[&creator],
        )
        .expect("configure auth mark");

        MarketCtx {
            market,
            vault,
            vault_authority,
            admin_dest_ata,
        }
    }

    fn oracle_seq(&self, market: &Pubkey) -> u64 {
        let d = self.svm.get_account(market).unwrap().data;
        state::read_asset_control_sequences(&d, 0).unwrap().oracle_observation
    }

    fn authority_epoch(&self, market: &Pubkey) -> u64 {
        let d = self.svm.get_account(market).unwrap().data;
        state::read_asset_control_sequences(&d, 0).unwrap().authority_epoch
    }

    fn generation_frontier(&self, market: &Pubkey) -> u64 {
        let mut d = self.svm.get_account(market).unwrap().data;
        let (_, g) = state::market_view_mut(&mut d).unwrap();
        g.header.next_market_id.get()
    }

    fn depth_pda(&self, market: &Pubkey) -> Pubkey {
        state::derive_depth_source(&self.program_id, market).0
    }

    fn claim_pda(&self, pool: &Pubkey) -> Pubkey {
        state::derive_pool_claim(&self.program_id, &pool.to_bytes()).0
    }

    fn set_depth_source(
        &mut self,
        market: &Pubkey,
        k: PoolKeys,
        old_pool: Option<Pubkey>,
    ) -> Result<(u64, Vec<String>), (String, Vec<String>)> {
        let ua = self.ua.insecure_clone();
        let mut accounts = vec![
            AccountMeta::new(ua.pubkey(), true),
            AccountMeta::new_readonly(self.program_data, false),
            AccountMeta::new(*market, false),
            AccountMeta::new(self.depth_pda(market), false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
            AccountMeta::new_readonly(k.pool, false),
            AccountMeta::new_readonly(k.base_vault, false),
            AccountMeta::new_readonly(k.quote_vault, false),
            AccountMeta::new_readonly(k.base_mint, false),
            AccountMeta::new_readonly(k.quote_mint, false),
            AccountMeta::new(self.claim_pda(&k.pool), false),
        ];
        if let Some(op) = old_pool {
            accounts.push(AccountMeta::new(self.claim_pda(&op), false));
        }
        // longtail RC27-3 (#841): tag 123 op 1 carries the market's LP-vault registry, vault-LP state
        // and bond-tranche PDAs after [10] (uninitialised here: no vault).
        for a in [
            state::derive_lp_vault_registry(&self.program_id, market).0,
            state::derive_vault_lp_state(&self.program_id, market).0,
            state::derive_bond_tranche(&self.program_id, market).0,
        ] {
            accounts.push(AccountMeta::new_readonly(a, false));
        }
        self.send(
            ProgInstruction::SetDepthSource {
                op: constants::DEPTH_SOURCE_OP_SET,
                asset_index: 0,
                market_id: 1,
            },
            accounts,
            &[&ua],
        )
    }

    fn clear_depth_source(
        &mut self,
        market: &Pubkey,
        pinned_pool: Pubkey,
    ) -> Result<(u64, Vec<String>), (String, Vec<String>)> {
        let ua = self.ua.insecure_clone();
        let accounts = vec![
            AccountMeta::new(ua.pubkey(), true),
            AccountMeta::new_readonly(self.program_data, false),
            AccountMeta::new(*market, false),
            AccountMeta::new(self.depth_pda(market), false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
            AccountMeta::new(self.claim_pda(&pinned_pool), false),
        ];
        self.send(
            ProgInstruction::SetDepthSource {
                op: constants::DEPTH_SOURCE_OP_CLEAR,
                asset_index: 0,
                market_id: 0,
            },
            accounts,
            &[&ua],
        )
    }

    fn resolve_as_creator(&mut self, m: &MarketCtx) {
        let creator = self.creator.insecure_clone();
        let frontier = self.generation_frontier(&m.market);
        let epoch = self.authority_epoch(&m.market);
        self.send(
            ProgInstruction::ResolveMarket {
                asset_generation_frontier: frontier,
                authority_epoch: epoch,
            },
            vec![
                AccountMeta::new_readonly(creator.pubkey(), true),
                AccountMeta::new(m.market, false),
            ],
            &[&creator],
        )
        .expect("creator resolves market");
    }

    fn beta_release_permissionless(&mut self, m: &MarketCtx) {
        let metas = vec![
            AccountMeta::new(self.gate_pda(), false),
            AccountMeta::new_readonly(m.market, false),
            AccountMeta::new(self.beta_market_pda(&m.market), false),
            AccountMeta::new(self.beta_creator_pda(&self.creator.pubkey()), false),
            AccountMeta::new(self.creator.pubkey(), false),
            AccountMeta::new(self.ua.pubkey(), false),
        ];
        self.send(ProgInstruction::BetaGateRelease, metas, &[])
            .expect("permissionless BetaGateRelease on resolved market");
    }

    fn close_slab_as_creator(&mut self, m: &MarketCtx) {
        let creator = self.creator.insecure_clone();
        let epoch = self.authority_epoch(&m.market);
        let (stake_pool, _) = Pubkey::find_program_address(
            &[constants::STAKE_POOL_SEED, m.market.as_ref()],
            &constants::STAKE_PROGRAM_ID,
        );
        let mut metas = vec![
            AccountMeta::new(creator.pubkey(), true),
            AccountMeta::new(m.market, false),
            AccountMeta::new(m.vault, false),
            AccountMeta::new_readonly(m.vault_authority, false),
            AccountMeta::new(m.admin_dest_ata, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.collateral, false),
            AccountMeta::new_readonly(stake_pool, false),
        ];
        if self.beta_gate {
            // BetaClass::CloseSlab pops the last account as ["beta_market", market].
            metas.push(AccountMeta::new_readonly(self.beta_market_pda(&m.market), false));
        }
        self.send(ProgInstruction::CloseSlab { authority_epoch: epoch }, metas, &[&creator])
            .expect("creator closes slab");
    }
}

fn run_deadlock_repro(so_path: PathBuf, beta_gate: bool, label: &str) {
    let mut h = Harness::new(so_path, beta_gate);
    let m1 = h.init_market(0x21);
    let pool_p = chill();
    let pool_p2 = sword();

    // 1. Upgrade Authority pins canonical PumpSwap pool P to market M1.
    h.warp(1);
    h.set_depth_source(&m1.market, pool_p, None)
        .expect("UA pins pool P to M1");

    let depth_pda = h.depth_pda(&m1.market);
    let claim_pda = h.claim_pda(&pool_p.pool);
    let depth_acct_before = h.svm.get_account(&depth_pda).expect("DepthSourceV22 exists");
    let claim_acct_before = h.svm.get_account(&claim_pda).expect("PoolClaimV22 exists");
    let claim_rec = state::read_pool_claim(&claim_acct_before.data).expect("valid PoolClaimV22");
    assert_eq!(claim_rec.pool, pool_p.pool.to_bytes());
    assert_eq!(claim_rec.market, m1.market.to_bytes());

    // 2. Creator (marketauth != UA, NO UA signature) resolves and closes M1.
    // On beta-gate, BetaGateRelease (tag 127 op 6) is permissionless on a Resolved market,
    // so creator STILL needs zero UA signatures to complete CloseSlab.
    h.warp(1);
    h.resolve_as_creator(&m1);
    if beta_gate {
        h.warp(1);
        h.beta_release_permissionless(&m1);
    }
    h.warp(1);
    h.close_slab_as_creator(&m1);

    let m1_after = h.svm.get_account(&m1.market).expect("tombstone exists");
    assert_eq!(m1_after.data.len(), constants::HEADER_LEN, "M1 shrunk to 16-byte tombstone");
    assert_eq!(m1_after.data[10], constants::KIND_CLOSED_MARKET, "M1 is KIND_CLOSED_MARKET");

    let depth_acct_after_close = h.svm.get_account(&depth_pda).expect("DepthSourceV22 still alive");
    let claim_acct_after_close = h.svm.get_account(&claim_pda).expect("PoolClaimV22 still alive");
    assert_eq!(depth_acct_after_close.owner, h.program_id);
    assert_eq!(claim_acct_after_close.owner, h.program_id);

    // 3. UA CLEARs the pin on the tombstone: claim released, pin PDA closed, both rents to the UA (base: Custom(5)).
    h.warp(1);
    let ua_before = h.svm.get_account(&h.ua.pubkey()).unwrap().lamports;
    let (_, clear_logs) = h
        .clear_depth_source(&m1.market, pool_p.pool)
        .unwrap_or_else(|(e, logs)| panic!("[{label}] CLEAR on the tombstone must succeed (base: Custom(5)): {e}\n{logs:#?}"));
    assert!(clear_logs.iter().any(|l| l.contains("g8_pool_claim_released")), "[{label}] {clear_logs:?}");
    assert!(clear_logs.iter().any(|l| l.contains("g8_depth_source_closed")), "[{label}] {clear_logs:?}");
    assert!(h.svm.get_account(&claim_pda).map_or(true, |a| a.lamports == 0 && a.data.is_empty()), "[{label}] claim closed");
    assert!(h.svm.get_account(&depth_pda).map_or(true, |a| a.lamports == 0 && a.data.is_empty()), "[{label}] pin PDA closed");
    let ua_after = h.svm.get_account(&h.ua.pubkey()).unwrap().lamports;
    let fee = 5_000;
    assert!(
        ua_after + fee >= ua_before + depth_acct_before.lamports + claim_acct_before.lamports,
        "[{label}] UA got both rents back: before {ua_before} after {ua_after}"
    );
    // The tombstone is untouched.
    let m1_still = h.svm.get_account(&m1.market).unwrap();
    assert_eq!((m1_still.data.len(), m1_still.data[10]), (constants::HEADER_LEN, constants::KIND_CLOSED_MARKET));
    // A second CLEAR has nothing to clear.
    h.warp(1);
    let again = h.clear_depth_source(&m1.market, pool_p.pool);
    assert!(again.unwrap_err().0.contains("Custom(129)"), "[{label}] no pin left: DepthSourceInvalid");

    // 4. Pool P can be pinned to a new market M2 (base: Custom(129) g8_pool_claimed_elsewhere).
    h.warp(1);
    let m2 = h.init_market(0x22);
    h.warp(1);
    h.set_depth_source(&m2.market, pool_p, None)
        .unwrap_or_else(|(e, logs)| panic!("[{label}] M2 pins P: {e}\n{logs:#?}"));
    let c2 = state::read_pool_claim(&h.svm.get_account(&claim_pda).unwrap().data).unwrap();
    assert_eq!(c2.market, m2.market.to_bytes());

    // 5. The tombstone still cannot be re-pinned (unchanged): Custom(4).
    h.warp(1);
    let (repin_err, _) = h.set_depth_source(&m1.market, pool_p2, Some(pool_p.pool)).expect_err("re-pin on tombstoned M1");
    assert!(repin_err.contains("Custom(4)"), "[{label}] {repin_err}");
}

#[test]
fn c2_clear_on_tombstone_releases_pool_claim_and_closes_pin_devnet() {
    run_deadlock_repro(devnet_so_path(), false, "devnet");
}

#[test]
fn c2_clear_on_tombstone_releases_pool_claim_and_closes_pin_beta_gate() {
    run_deadlock_repro(beta_gate_so_path(), true, "devnet,beta-gate");
}

#[test]
fn c2_clear_before_close_slab_then_clear_on_tombstone_recovers_pin_rent() {
    let mut h = Harness::new(devnet_so_path(), false);
    let m1 = h.init_market(0x31);
    let pool_p = chill();

    h.warp(1);
    h.set_depth_source(&m1.market, pool_p, None).expect("pin P to M1");
    let depth_pda = h.depth_pda(&m1.market);
    let claim_pda = h.claim_pda(&pool_p.pool);

    // Resolve M1, then CLEAR BEFORE CloseSlab (happy-path control).
    h.warp(1);
    h.resolve_as_creator(&m1);
    h.warp(1);
    h.clear_depth_source(&m1.market, pool_p.pool)
        .expect("CLEAR before CloseSlab succeeds on Resolved market");
    assert!(
        h.svm.get_account(&claim_pda).map_or(true, |a| a.data.is_empty() && a.lamports == 0),
        "PoolClaimV22 released before CloseSlab"
    );

    h.warp(1);
    h.close_slab_as_creator(&m1);

    // M2 CAN pin pool P when CLEAR ran before CloseSlab.
    h.warp(1);
    let m2 = h.init_market(0x32);
    h.warp(1);
    h.set_depth_source(&m2.market, pool_p, None)
        .expect("M2 can pin P after pre-CloseSlab CLEAR");
    let c2 = state::read_pool_claim(&h.svm.get_account(&claim_pda).unwrap().data).unwrap();
    assert_eq!(c2.market, m2.market.to_bytes());

    // CLEAR before CloseSlab keeps a cleared pin record (unchanged); a CLEAR on the tombstone closes it, rent to the UA
    // (base: Custom(5), rent stranded).
    let ds_after = h.svm.get_account(&depth_pda).expect("cleared pin record kept by the live-market CLEAR");
    assert_eq!(ds_after.owner, h.program_id);
    let ua_before = h.svm.get_account(&h.ua.pubkey()).unwrap().lamports;
    h.warp(1);
    let (_, logs) = h
        .clear_depth_source(&m1.market, pool_p.pool)
        .unwrap_or_else(|(e, logs)| panic!("CLEAR on the tombstone (cleared pin) must succeed: {e}\n{logs:#?}"));
    assert!(logs.iter().any(|l| l.contains("g8_depth_source_closed")), "{logs:?}");
    assert!(!logs.iter().any(|l| l.contains("g8_pool_claim_released")), "the cleared pin holds no claim: {logs:?}");
    assert!(h.svm.get_account(&depth_pda).map_or(true, |a| a.lamports == 0 && a.data.is_empty()));
    let ua_after = h.svm.get_account(&h.ua.pubkey()).unwrap().lamports;
    assert!(ua_after + 5_000 >= ua_before + ds_after.lamports, "pin rent back to the UA");
    // M2's claim on P is untouched.
    let c2b = state::read_pool_claim(&h.svm.get_account(&claim_pda).unwrap().data).unwrap();
    assert_eq!(c2b.market, m2.market.to_bytes());
}
