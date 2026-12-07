-- Abstract protocol policy; cryptographic primitives are NOT proved here.
structure Checks where
  version : Bool
  context : Bool
  sequence : Bool
  shape : Bool
  ml : Bool
  slh : Bool
  codec : Bool

def accept (c : Checks) : Bool :=
  c.version && c.context && c.sequence && c.shape && c.ml && c.slh && c.codec

theorem requires_ml (c : Checks) (h : accept c = true) : c.ml = true := by
  cases c with
  | mk v x n s m l b =>
    cases v <;> cases x <;> cases n <;> cases s <;> cases m <;> cases l <;> cases b <;> simp_all [accept]

theorem requires_slh (c : Checks) (h : accept c = true) : c.slh = true := by
  cases c with
  | mk v x n s m l b =>
    cases v <;> cases x <;> cases n <;> cases s <;> cases m <;> cases l <;> cases b <;> simp_all [accept]

theorem rejects_wrong_version (c : Checks) (h : c.version = false) : accept c = false := by
  simp [accept, h]

theorem rejects_wrong_context (c : Checks) (h : c.context = false) : accept c = false := by
  simp [accept, h]

theorem rejects_wrong_sequence (c : Checks) (h : c.sequence = false) : accept c = false := by
  simp [accept, h]

theorem rejects_bad_shape (c : Checks) (h : c.shape = false) : accept c = false := by
  simp [accept, h]
