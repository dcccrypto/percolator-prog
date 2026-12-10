//! INV-018, tag 46: a resolved top-up payout that the portfolio's owner did not sign is made
//! in the primary (deposit) mint (#477, upstream 0b06131f; #749 fix in #824).
//!
//! `marketauth` names the secondary mint while the market is empty, and the secondary vault
//! holds whatever was sent to it. `ClaimResolvedPayoutTopup` never needs an owner signature.
//! If the caller chose the mint, every depositor could be paid in a secondary mint of the
//! authority's making: the claims are cleared, the deposits stay in the primary vault, and
//! `CloseSlab` pays them to the authority.
//!
//! Ported from #761 (superseded by #824). #824 already tests `CloseResolved` (tag 30) in
//! `v16_cu.rs` (`issue749_*close_resolved*`), so only the tag 46 half is kept here. An
//! unsigned call presents the market group's NFT registry PDA at index 7 (GH#496). The
//! secondary vault's balance and the top-up receipt are installed directly.

use super::*;

/// An unsigned terminal payout proves the portfolio is not NFT-escrowed by presenting the
/// market group's canonical registry PDA at index 7 (GH#496).
fn nft_registry_meta(env: &V16CuEnv) -> AccountMeta {
    AccountMeta::new_readonly(
        state::derive_nft_registry(&env.program_id, &env.market).0,
        false,
    )
}

fn fund_secondary_vault(env: &mut V16CuEnv, secondary: Pubkey, amount: u64) -> Pubkey {
    let secondary_vault = canonical_vault_ata(&env.vault_authority, &secondary);
    env.svm
        .set_account(
            secondary_vault,
            Account {
                lamports: 1_000_000_000,
                data: make_token_data(secondary, env.vault_authority, amount),
                owner: spl_token::ID,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    secondary_vault
}

fn is_invalid_mint_error(error: &str) -> bool {
    error.contains(&format!("Custom({})", PercolatorError::InvalidMint as u32))
}

struct PendingTopup {
    env: V16CuEnv,
    owner: Keypair,
    portfolio: Pubkey,
    secondary_vault: Pubkey,
    secondary_dest: Pubkey,
    primary_dest: Pubkey,
}

/// A receipt that is owed a top-up of 60: a payout snapshot of 100 with 40 paid and 60 in
/// the engine vault. The state is installed directly; both vaults hold 60.
fn pending_topup_with_secondary_rail() -> PendingTopup {
    let mut env = V16CuEnv::new();
    let secondary = env.create_mint();
    env.update_base_unit_mints_with_cu(env.mint, secondary);
    let secondary_vault = fund_secondary_vault(&mut env, secondary, 60);
    env.set_token_account_amount(env.vault, env.mint, env.vault_authority, 60);
    let owner = Keypair::new();
    let portfolio = env.create_portfolio(&owner);
    let mut market_account = env.svm.get_account(&env.market).unwrap();
    let mut portfolio_account = env.svm.get_account(&portfolio).unwrap();
    let (cfg, mut group) = state::read_market(&market_account.data).unwrap();
    let mut account = state::read_portfolio(&portfolio_account.data).unwrap();
    group.mode = MarketModeV16::Resolved;
    group.resolved_slot = 1;
    group.current_slot = 1;
    group.vault = 60;
    group.payout_snapshot_captured = true;
    group.payout_snapshot = 100;
    group.resolved_payout_ledger = ResolvedPayoutLedgerV16 {
        snapshot_residual: 100,
        terminal_claim_exact_receipts_num: 100 * BOUND_SCALE,
        terminal_claim_bound_unreceipted_num: 0,
        current_payout_rate_num: 100 * BOUND_SCALE,
        current_payout_rate_den: 100 * BOUND_SCALE,
        snapshot_slot: 1,
        payout_halted: false,
        finalized: false,
    };
    account.resolved_payout_receipt =
        ResolvedPayoutReceiptV16 {
            present: true,
            prior_bound_contribution_num: 100 * BOUND_SCALE,
            live_released_face_at_receipt: 0,
            terminal_positive_claim_face: 100,
            paid_effective: 40,
            finalized: false,
        };
    state::write_market(&mut market_account.data, &cfg, &group).unwrap();
    state::write_portfolio(&mut portfolio_account.data, &account).unwrap();
    env.svm.set_account(env.market, market_account).unwrap();
    env.svm.set_account(portfolio, portfolio_account).unwrap();
    let secondary_dest = env.token_account_for_mint(secondary, owner.pubkey(), 0);
    let primary_dest = env.token_account(owner.pubkey(), 0);
    PendingTopup {
        env,
        owner,
        portfolio,
        secondary_vault,
        secondary_dest,
        primary_dest,
    }
}

impl PendingTopup {
    fn claim(&mut self, dest: Pubkey, vault: Pubkey, signed: bool) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        let signers: Vec<&Keypair> = if signed { vec![&self.owner] } else { vec![] };
        self.env.send(
            ProgInstruction::ClaimResolvedPayoutTopup,
            vec![
                AccountMeta::new_readonly(self.owner.pubkey(), signed),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.portfolio, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(self.env.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                nft_registry_meta(&self.env),
            ],
            &signers,
        )
    }

    fn frame(&self) -> Vec<Option<Account>> {
        [
            self.env.market,
            self.portfolio,
            self.env.vault,
            self.secondary_vault,
            self.secondary_dest,
            self.primary_dest,
        ]
        .map(|key| self.env.svm.get_account(&key))
        .to_vec()
    }

    fn receipt_is_paid_in_full(&self) -> bool {
        let account = self.env.portfolio_state(self.portfolio);
        let receipt = account.resolved_payout_receipt;
        receipt.paid_effective == 100 && receipt.finalized
    }
}

/// Anyone can claim a receipt top-up for its owner. Unsigned, it is paid in the deposit mint.
#[test]
fn v16_inv018_unsigned_topup_payout_is_primary_mint() {
    let mut world = pending_topup_with_secondary_rail();
    let before = world.frame();
    let error = world
        .claim(world.secondary_dest, world.secondary_vault, false)
        .expect_err("an unsigned top-up claim must not choose the secondary mint");
    assert!(is_invalid_mint_error(&error), "{error}");
    assert_eq!(world.frame(), before, "the refused claim rolls back");

    world
        .claim(world.primary_dest, world.env.vault, false)
        .expect("the unsigned top-up claim pays the deposit mint");
    assert_eq!(world.env.token_amount(world.primary_dest), 60);
    assert_eq!(world.env.token_amount(world.secondary_dest), 0);
    assert_eq!(world.env.token_amount(world.env.vault), 0);
    assert_eq!(world.env.token_amount(world.secondary_vault), 60);
    assert_eq!(world.env.market_state().1.vault, 0);
    assert!(world.receipt_is_paid_in_full());
}

/// The owner's signature still selects the secondary mint for its top-up.
#[test]
fn v16_inv018_owner_signed_topup_payout_may_take_secondary_mint() {
    let mut world = pending_topup_with_secondary_rail();
    world
        .claim(world.secondary_dest, world.secondary_vault, true)
        .expect("the owner may take its top-up in the secondary mint");
    assert_eq!(world.env.token_amount(world.secondary_dest), 60);
    assert_eq!(world.env.token_amount(world.primary_dest), 0);
    assert_eq!(world.env.token_amount(world.secondary_vault), 0);
    assert_eq!(world.env.token_amount(world.env.vault), 60);
    assert_eq!(world.env.market_state().1.vault, 0);
    assert!(world.receipt_is_paid_in_full());
}
