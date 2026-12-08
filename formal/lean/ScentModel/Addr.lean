/-!
# Dual-stack addresses

`canonical` is `scent_core::addr::canonical`: an IPv4 address that a dual-stack
socket reports in IPv6 form becomes IPv4, so a socket and its packets get the
same key.
-/

namespace Scent

inductive Ip where
  | v4 (a : BitVec 32)
  | v6 (a : BitVec 128)
  deriving DecidableEq, Repr

def canonical : Ip → Ip
  | .v4 a => .v4 a
  | .v6 a =>
    -- ::ffff:a.b.c.d (mapped), then ::a.b.c.d (compatible) except :: and ::1.
    if a >>> 32 = 0xffff#128 then .v4 (a.truncate 32)
    else if a >>> 32 = 0#128 ∧ a ≠ 0#128 ∧ a ≠ 1#128 then .v4 (a.truncate 32)
    else .v6 a

/-- Normalizing twice changes nothing. -/
theorem canonical_idem (x : Ip) : canonical (canonical x) = canonical x := by
  cases x with
  | v4 a => rfl
  | v6 a =>
    by_cases h1 : a >>> 32 = 0xffff#128
    · rw [canonical, ite_eq_left h1]; rfl
    · by_cases h2 : a >>> 32 = 0#128 ∧ a ≠ 0#128 ∧ a ≠ 1#128
      · rw [canonical, ite_eq_right h1, ite_eq_left h2]; rfl
      · rw [canonical, ite_eq_right h1, ite_eq_right h2, canonical, ite_eq_right h1, ite_eq_right h2]

/-- A mapped address, ::ffff:a.b.c.d, becomes exactly its IPv4 address. -/
theorem mapped_to_v4 (v : BitVec 32) :
    canonical (.v6 (BitVec.ofNat 128 (0xffff * 2 ^ 32 + v.toNat))) = .v4 v := by
  have h1 : BitVec.ofNat 128 (0xffff * 2 ^ 32 + v.toNat) >>> 32 = 0xffff#128 := by bv_omega
  have h2 : (BitVec.ofNat 128 (0xffff * 2 ^ 32 + v.toNat)).truncate 32 = v := by bv_omega
  rw [canonical, ite_eq_left h1, h2]

/-- The unspecified and loopback addresses stay IPv6. -/
theorem keeps_unspecified_and_loopback :
    canonical (.v6 0#128) = .v6 0#128 ∧ canonical (.v6 1#128) = .v6 1#128 := by
  decide

/-- An address with any of its top 96 bits set (other than the mapped
prefix) stays IPv6. -/
theorem keeps_real_v6 (a : BitVec 128) (h1 : a >>> 32 ≠ 0xffff#128) (h2 : a >>> 32 ≠ 0#128) :
    canonical (.v6 a) = .v6 a := by
  have h3 : ¬(a >>> 32 = 0#128 ∧ a ≠ 0#128 ∧ a ≠ 1#128) := fun h => h2 h.1
  rw [canonical, ite_eq_right h1, ite_eq_right h3]

end Scent
