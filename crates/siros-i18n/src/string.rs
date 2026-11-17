//! `:string` (spec/functions/string.md): it formats its operand's text as given and selects the
//! key equal to it. It ignores the options a call writes, as spec/functions/README.md permits.

use crate::chain::{Chain, Root};
use crate::error::Refusal;
use crate::format::Function;

/// Checks a chain of `:string` calls: an operand, and calls of `:string` alone.
///
/// # Errors
///
/// [`Refusal::Operand`] for a chain without an operand or with a call of another function.
pub(crate) fn check(chain: &Chain<'_>) -> Result<(), Refusal> {
    if chain.root == Root::None || chain.calls().any(|call| call.function != Function::String) {
        return Err(Refusal::Operand);
    }
    Ok(())
}
