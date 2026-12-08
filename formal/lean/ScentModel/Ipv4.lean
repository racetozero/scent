/-!
# IPv4 header bounds: no panic on any packet

`body` is `scent_core::parse::ipv4_body`: from the captured length, the
header length (IHL × 4) and the IP total length, where the transport header
starts and ends. Rust's `Ord::clamp(lo, hi)` panics when `lo > hi`; `clamp?`
models that panic as `none`, so "never panics" is a theorem about every
input, not a test of some.

The first version (`bodyOld`) clamped before it checked that the header fit
in the capture. `old_panics` is the counterexample Lean finds: 42 bytes
captured, a header that claims 48. A single such packet stopped the capture
thread.
-/

namespace Scent

/-- Rust's `Ord::clamp`; `none` is the panic. -/
def clamp? (x lo hi : Nat) : Option Nat :=
  if lo ≤ hi then some (max lo (min x hi)) else none

inductive Bounds where
  | panic
  | reject
  | body (start stop : Nat)
  deriving DecidableEq, Repr

/-- The first version of `parse_v4`. -/
def bodyOld (captured ihl total : Nat) : Bounds :=
  if ihl < 20 ∨ captured < 20 then .reject
  else match clamp? total ihl captured with
    | none => .panic
    | some e => .body ihl e

/-- The current `ipv4_body`. -/
def body (captured ihl total : Nat) : Bounds :=
  if ihl < 20 ∨ captured < ihl then .reject
  else match clamp? total ihl captured with
    | none => .panic
    | some e => .body ihl e

/-- The bug: a short capture with a long header made `clamp` panic. -/
theorem old_panics : bodyOld 42 48 0 = .panic := by decide

/-- No input makes the current rule panic. -/
theorem never_panics (captured ihl total : Nat) : body captured ihl total ≠ .panic := by
  unfold body clamp?
  split
  · simp
  · rename_i h
    have : ihl ≤ captured := by omega
    simp [this]

/-- The transport header lies inside the capture, after a full IP header,
and never past the IP total length when that length covers the header. -/
theorem body_in_capture (captured ihl total start stop : Nat)
    (h : body captured ihl total = .body start stop) :
    20 ≤ start ∧ start ≤ stop ∧ stop ≤ captured ∧ (start ≤ total → stop ≤ total) := by
  unfold body clamp? at h
  split at h
  · simp at h
  · rename_i hn
    have hle : ihl ≤ captured := by omega
    simp only [hle, ite_true] at h
    simp only [Bounds.body.injEq] at h
    omega

end Scent
