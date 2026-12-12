import Lake
open Lake DSL

package «gis-spec» where
  -- Formal verification and differential testing oracle for Real Estate Valuation & Catchment GIS

@[default_target]
lean_lib «GisSpec» where
  -- Core specification and machine-checked theorems

@[default_target]
lean_exe «gis-oracle» where
  root := `GisSpec.OracleMain
  supportInterpreter := true
  moreLinkArgs := if System.Platform.isOSX then #["-Wl,-no_data_const"] else #[]
