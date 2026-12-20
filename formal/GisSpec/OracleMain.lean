/-
  Real Estate Valuation & Trade-Area Catchment GIS — Executable Oracle CLI
  File: formal/GisSpec/OracleMain.lean
  License: MIT
-/

import GisSpec.State
import GisSpec.Theorems
import Lean.Data.Json

open GisSpec
open Lean (Json toJson)

/-- Simple deterministic LCG pseudo-random generator matching Python/SQL test harness. -/
def nextRand (state : Nat) : Nat :=
  (state * 1103515245 + 12345) % 2147483648

def genSales (seed : Nat) : List SaleCandidate :=
  let s1 := nextRand seed
  let s2 := nextRand s1
  let s3 := nextRand s2
  let s4 := nextRand s3
  let s5 := nextRand s4
  let s6 := nextRand s5
  [
    { saleId := "A"
      tenantId := 1
      zone := 1
      distanceM := 150 + (s1 % 400)
      txStartDays := 200
      txEndDays := 240
      publishedDays := 250
      adjustedUnitPrice := 180000 + (s1 % 30000)
      verifiedAndEntitled := true },
    { saleId := "B"
      tenantId := 1
      zone := 1
      distanceM := 200 + (s2 % 380)
      txStartDays := 210
      txEndDays := 260
      publishedDays := 265
      adjustedUnitPrice := 195000 + (s2 % 30000)
      verifiedAndEntitled := true },
    { saleId := "C"
      tenantId := 1
      zone := 1
      distanceM := 250 + (s3 % 450)
      txStartDays := 220
      txEndDays := 270
      publishedDays := 272
      adjustedUnitPrice := 210000 + (s3 % 35000)
      verifiedAndEntitled := true },
    { saleId := "D"
      tenantId := 1
      zone := if s4 % 3 == 0 then 1 else 2
      distanceM := 300 + (s4 % 350)
      txStartDays := 215
      txEndDays := 265
      publishedDays := 270
      adjustedUnitPrice := 240000 + (s4 % 25000)
      verifiedAndEntitled := true },
    { saleId := "E"
      tenantId := 1
      zone := 1
      distanceM := 320 + (s5 % 250)
      txStartDays := 230
      txEndDays := 270
      publishedDays := 270 + (s5 % 20)
      adjustedUnitPrice := 205000 + (s5 % 20000)
      verifiedAndEntitled := true },
    { saleId := "F"
      tenantId := if s6 % 4 == 0 then 2 else 1
      zone := 1
      distanceM := 180 + (s6 % 500)
      txStartDays := 260
      txEndDays := 260 + (s6 % 30)
      publishedDays := 273
      adjustedUnitPrice := 199500
      verifiedAndEntitled := (s6 % 5 != 0) }
  ]

def genMeshes (seed : Nat) : List MeshCell :=
  let m1 := nextRand (seed + 97)
  let m2 := nextRand m1
  let m3 := nextRand m2
  let m4 := nextRand m3
  let m5 := nextRand m4
  let m6 := nextRand m5
  [
    { meshId := "M1", pop := 50 + (m1 % 120), reachA := (m1 % 2 == 0), reachB := (m1 % 3 != 0), confidential := false },
    { meshId := "M2", pop := 60 + (m2 % 140), reachA := (m2 % 3 == 0), reachB := true, confidential := false },
    { meshId := "M3", pop := 70 + (m3 % 110), reachA := true, reachB := (m3 % 2 == 0), confidential := false },
    { meshId := "M4", pop := 80 + (m4 % 90), reachA := false, reachB := (m4 % 2 == 1), confidential := false },
    { meshId := "M5", pop := 40 + (m5 % 100), reachA := (m5 % 2 == 1), reachB := (m5 % 2 == 1), confidential := false },
    { meshId := "M6", pop := 15 + (m6 % 30), reachA := true, reachB := true, confidential := (m6 % 4 == 0) }
  ]

def formatStringList (xs : List String) : String :=
  "[" ++ String.intercalate ", " (xs.map (fun s => "\"" ++ s ++ "\"")) ++ "]"

def boolToJson (b : Bool) : String :=
  if b then "true" else "false"

private def seedValuation (sales : List SaleCandidate) : List SaleCandidate × ValuationOutcome :=
  let eligible := selectEligibleSales 1 1 600 ⟨274, 274⟩ sales
  (eligible, evaluateValuation eligible 150 3)

def runSeedTrace (seed : Nat) : String :=
  let reqTenant : Nat := 1
  let (eligible, valOutcome) := seedValuation (genSales seed)
  let adoptedIds := eligible.map (fun s => s.saleId)
  let (valStatus, refPriceYen) :=
    match valOutcome with
    | ValuationOutcome.insufficientEvidence => ("insufficient_evidence", 0)
    | ValuationOutcome.completed p => ("completed", p)
  let meshes := genMeshes seed
  let popA := totalPopA meshes
  let popB := totalPopB meshes
  let popOverlap := totalPopOverlap meshes
  let popUnion := totalPopUnion meshes
  let popAddedB := totalPopAddedB meshes
  let releaseFrozen := (seed % 7 != 0)
  let creatorId : Nat := 101
  let reviewerId : Nat := if seed % 5 == 0 then 101 else 202
  let reviewAllowed := canApproveRun releaseFrozen creatorId reviewerId
  let entitledMaxZoom : Nat := 18
  let requestedZoom : Nat := 14 + (seed % 7)
  let tileAllowed := canAccessFeature IsolationMode.deploymentStamp (some reqTenant) 1 entitledMaxZoom requestedZoom
  let invHold : Bool :=
    decide (popUnion + popOverlap = popA + popB) &&
    decide (popA + popAddedB = popUnion) &&
    decide (popAddedB ≤ popB)
  "{" ++
    "\"seed\": " ++ toString seed ++ ", " ++
    "\"adopted_sale_ids\": " ++ formatStringList adoptedIds ++ ", " ++
    "\"valuation_status\": \"" ++ valStatus ++ "\", " ++
    "\"reference_price_yen\": " ++ toString refPriceYen ++ ", " ++
    "\"pop_a\": " ++ toString popA ++ ", " ++
    "\"pop_b\": " ++ toString popB ++ ", " ++
    "\"pop_overlap\": " ++ toString popOverlap ++ ", " ++
    "\"pop_union\": " ++ toString popUnion ++ ", " ++
    "\"pop_added_b\": " ++ toString popAddedB ++ ", " ++
    "\"review_allowed\": " ++ boolToJson reviewAllowed ++ ", " ++
    "\"tile_allowed\": " ++ boolToJson tileAllowed ++ ", " ++
    "\"invariants_all_hold\": " ++ boolToJson invHold ++
  "}"

def parseSeedArg : List String → Nat
  | "--seed" :: n :: _ => n.toNat?.getD 0
  | _ :: rest => parseSeedArg rest
  | [] => 0

def hasBatchFlag : List String → Option (Nat × Nat)
  | "--batch" :: startStr :: countStr :: _ =>
      some (startStr.toNat?.getD 0, countStr.toNat?.getD 1)
  | _ :: rest => hasBatchFlag rest
  | [] => none

private def valuationCase (seed : Nat) : Json :=
  let sales := genSales seed
  let (eligible, outcome) := seedValuation sales
  let status := match outcome with
    | .insufficientEvidence => "insufficient_evidence"
    | .completed _ => "completed"
  Json.mkObj [
    ("seed", toJson seed),
    ("sales", toJson (sales.map fun s => Json.mkObj [
      ("id", toJson s.saleId), ("tenant", toJson s.tenantId), ("zone", toJson s.zone),
      ("distance", toJson s.distanceM), ("start", toJson s.txStartDays), ("end", toJson s.txEndDays),
      ("published", toJson s.publishedDays), ("unit_yen", toJson s.adjustedUnitPrice),
      ("verified", toJson s.verifiedAndEntitled)
    ])),
    ("adopted_ids", toJson (eligible.map (·.saleId))),
    ("status", toJson status)
  ]

def main (args : List String) : IO Unit := do
  if let ["--runtime-valuation-batch", countStr] := args then
    let some count := countStr.toNat? | throw (IO.userError "Expected a natural case count")
    let mut items := #[]
    for i in [0:count] do
      items := items.push (valuationCase (i + 1))
    IO.println (Json.arr items).compress
    return
  match hasBatchFlag args with
  | some (startSeed, count) =>
      let mut items : List String := []
      for i in [0:count] do
        items := items ++ [runSeedTrace (startSeed + i)]
      IO.println ("[" ++ String.intercalate ",\n" items ++ "]")
  | none =>
      let seed := parseSeedArg args
      IO.println (runSeedTrace seed)
