import ScentModel

/-!
The Lean model as a program, for the differential test
(`crates/scent-core/tests/lean_model.rs`). One query per line on stdin, one
answer per line on stdout:

    s <14 digits>        status: 13 Booleans (0/1) and the ICMP kind (0-3)
                         at position 10, in `Observed` field order
    v <9 counts>         verdict and headline status
    q <next> <seq>       TCP sequence: 1 if behind
    a 4 <n> | a 6 <n>    canonical address (n decimal)
    b <cap> <ihl> <tot>  IPv4 body bounds: "start stop", "reject" or "panic"
-/


open Scent

def Scent.Status.name : Status → String
  | .connecting => "connecting" | .open_ => "open" | .closed => "closed"
  | .noReply => "no_reply" | .refused => "refused" | .rejected => "rejected"
  | .unreachable => "unreachable" | .reset => "reset" | .failed => "failed"

def Scent.Verdict.name : Verdict → String
  | .allowed => "allowed" | .blocked => "blocked" | .partly => "partial"
  | .unknown => "unknown" | .pending => "pending"

def bit (s : String) (i : Nat) : Bool := s.toList.getD i '0' == '1'

def observed (s : String) : Observed :=
  let icmp := match s.toList.getD 9 '0' with
    | '1' => some Unreach.port | '2' => some Unreach.prohibited | '3' => some Unreach.host
    | _ => none
  ⟨bit s 0, bit s 1, bit s 2, bit s 3, bit s 4, bit s 5, bit s 6, bit s 7, bit s 8, icmp,
   bit s 10, bit s 11, bit s 12, bit s 13⟩

def answer (line : String) : String :=
  match (String.ofList (line.toList.filter (fun c => c != '\n' && c != '\r'))).splitOn " " with
  | ["s", bits] => (statusOf (observed bits)).name
  | "v" :: rest =>
    match rest.map String.toNat! with
    | [a, b, c, d, e, f, g, h, i] =>
      let counts : Counts := ⟨a, b, c, d, e, f, g, h, i⟩
      let v := verdictOf counts
      s!"{v.name} {(headlineOf counts v).name}"
    | _ => "error"
  | ["q", next, seq] =>
    if behind (BitVec.ofNat 32 next.toNat!) (BitVec.ofNat 32 seq.toNat!) then "1" else "0"
  | ["a", "4", n] => match canonical (.v4 (BitVec.ofNat 32 n.toNat!)) with
    | .v4 a => s!"4 {a.toNat}" | .v6 a => s!"6 {a.toNat}"
  | ["a", "6", n] => match canonical (.v6 (BitVec.ofNat 128 n.toNat!)) with
    | .v4 a => s!"4 {a.toNat}" | .v6 a => s!"6 {a.toNat}"
  | ["b", c, i, t] => match body c.toNat! i.toNat! t.toNat! with
    | .body s e => s!"{s} {e}" | .reject => "reject" | .panic => "panic"
  | _ => "error"

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  stdout.putStrLn (answer line)
  loop stdin stdout

def main : IO Unit := do
  let stdout ← IO.getStdout
  loop (← IO.getStdin) stdout
  stdout.flush
