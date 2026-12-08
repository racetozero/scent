/-!
# TCP sequence numbers across the wrap

`behind` is `scent_core::tracker::seq_behind`: when a segment does not start
where the reassembly buffer expects it, is it an old one (a retransmission,
ignore it) or a new one after a gap (stop)? Sequence numbers wrap at 2^32.
-/

namespace Scent

def behind (next seq : BitVec 32) : Bool := decide ((next - seq).toNat < 2 ^ 30)

/-- A segment that starts up to 2^30 - 1 bytes before the expected point is
behind, wherever the expected point is, including just after the wrap. -/
theorem recent_is_behind (next k : BitVec 32) (h : k.toNat < 2 ^ 30) :
    behind next (next - k) = true := by
  simp only [behind, decide_eq_true_eq]
  have : next - (next - k) = k := by bv_omega
  rw [this]; exact h

/-- A segment that starts 1 to 2^31 bytes after the expected point (a gap) is
never mistaken for a retransmission. -/
theorem gap_is_not_behind (next k : BitVec 32) (h1 : 0 < k.toNat) (h2 : k.toNat ≤ 2 ^ 31) :
    behind next (next + k) = false := by
  simp only [behind, decide_eq_false_iff_not, Nat.not_lt]
  have : (next - (next + k)).toNat = 2 ^ 32 - k.toNat := by bv_omega
  omega

end Scent
