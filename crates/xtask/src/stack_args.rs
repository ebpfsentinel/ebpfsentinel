//! Refuse an object whose code names a register past `r10`.
//!
//! A call between eBPF functions passes five arguments in `r1` to `r5`; the
//! compiler passes a sixth and later ones through `r11`, a register the
//! kernel keeps for itself, and the verifier then refuses the whole program
//! with `R11 is invalid`. The build succeeds and nothing fails until an agent
//! loads the object, so the check runs here, on every object the build makes.

use std::path::Path;

use anyhow::{Context, Result};
use aya_obj::Object;
use aya_obj::generated::bpf_insn;

/// The highest register an eBPF instruction may name: `r10`, the frame pointer.
const LAST_REGISTER: u8 = 10;

/// Whether `insn` names a register past `r10`, as its destination or source.
fn names_register_past_r10(insn: &bpf_insn) -> bool {
    insn.dst_reg() > LAST_REGISTER || insn.src_reg() > LAST_REGISTER
}

/// The functions of `object` that name a register past `r10`, by name.
fn functions_past_r10(object: &Object) -> Vec<String> {
    object
        .functions
        .values()
        .filter(|function| function.instructions.iter().any(names_register_past_r10))
        .map(|function| function.name.clone())
        .collect()
}

/// Fail when the object at `path` names a register past `r10` anywhere.
///
/// # Errors
///
/// The object cannot be read or parsed, or one of its functions names such
/// a register: that function takes more than five arguments and is not
/// inlined, and its arguments are to be gathered behind a reference.
pub fn check(path: &Path) -> Result<()> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let object = Object::parse(&bytes).with_context(|| format!("parse {}", path.display()))?;
    let offending = functions_past_r10(&object);
    if offending.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "{}: {} pass arguments on the stack through r11, which the verifier refuses; \
         gather the arguments past the fifth behind a reference",
        path.display(),
        offending.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insn(dst: u8, src: u8) -> bpf_insn {
        // SAFETY: `bpf_insn` is plain data, every bit pattern a valid value.
        let mut insn: bpf_insn = unsafe { std::mem::zeroed() };
        insn.set_dst_reg(dst);
        insn.set_src_reg(src);
        insn
    }

    #[test]
    fn a_store_through_r11_is_caught_and_the_frame_pointer_is_not() {
        assert!(names_register_past_r10(&insn(11, 6)));
        assert!(names_register_past_r10(&insn(0, 11)));
        assert!(!names_register_past_r10(&insn(10, 1)));
        assert!(!names_register_past_r10(&insn(0, 0)));
    }
}
