//! F-M5-G1: pure verdict of the escrowed terminal-payout guard (`escrowed_terminal_payout_decision`),
//! the Rust image of Lean `terminalPayoutFixed` (NftMath.lean Part A′). Host unit tests only.
#![cfg(not(kani))]

use percolator_prog::processor::{escrowed_terminal_payout_decision, nft_holder_auth_decision};

/// Old V2.2 guard: unsigned escrowed payout used `authorize` = owner short-circuit OR holder.
fn v22_old(
    signed: bool,
    escrowed: bool,
    payee_is_portfolio_owner: bool,
    holder_proof: bool,
) -> bool {
    signed || !escrowed || payee_is_portfolio_owner || holder_proof
}

#[test]
fn fm5_g1_unsigned_escrowed_requires_holder_proof() {
    // Unsigned, escrowed, no holder proof: refused (the escrow-PDA self-payee case).
    assert!(!escrowed_terminal_payout_decision(false, true, false));
    // Unsigned, escrowed, valid holder proof: admitted (genuine holder, incl. escrow PDA parked NFT).
    assert!(escrowed_terminal_payout_decision(false, true, true));
    // Signed, or not escrowed: unchanged from V2.2.
    assert!(escrowed_terminal_payout_decision(true, true, false));
    assert!(escrowed_terminal_payout_decision(false, false, false));
}

#[test]
fn fm5_g1_fix_only_removes_the_pda_self_payee() {
    for signed in [false, true] {
        for escrowed in [false, true] {
            for self_payee in [false, true] {
                for hp in [false, true] {
                    let old = v22_old(signed, escrowed, self_payee, hp);
                    let new = escrowed_terminal_payout_decision(signed, escrowed, hp);
                    if old && !new {
                        // Exactly the Lean `terminalPayoutFixed_keeps` exclusion.
                        assert!(!signed && escrowed && self_payee && !hp);
                    }
                    assert!(!new || old, "the fix never admits more than V2.2");
                }
            }
        }
    }
}

/// The holder verdict itself refuses a payee equal to the escrow PDA unless that PDA's token
/// account holds the bound NFT (ata_owner == signer == escrow PDA, amount 1).
#[test]
fn fm5_g1_holder_verdict_escrow_pda_payee() {
    let escrow = [1u8; 32];
    let portfolio = [30u8; 32];
    let mint = [20u8; 32];
    let mg = [40u8; 32];
    let third_party = [5u8; 32];
    // Escrow-PDA payee, NFT held by a third party: refused.
    assert!(!nft_holder_auth_decision(
        escrow,
        escrow,
        true,
        portfolio,
        portfolio,
        true,
        mg,
        mg,
        7,
        7,
        mint,
        mint,
        escrow,
        third_party,
        1,
        true
    ));
    // Escrow-PDA payee, NFT parked in the escrow PDA's own token account: admitted.
    assert!(nft_holder_auth_decision(
        escrow, escrow, true, portfolio, portfolio, true, mg, mg, 7, 7, mint, mint, escrow, escrow,
        1, true
    ));
}
