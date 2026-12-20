//! CRQC (cryptographically relevant quantum computer) at-rest Ed25519 harvesting model
//! and "Time-to-Drain vs SIMD-0782 Emergency Cutover" calculation.
//!
//! Sources (see /README.md for full citations):
//! - arXiv:2603.28846 (Mar 30, 2026), Babbush et al., Google Quantum AI: 256-bit ECDLP in
//!   1,200-1,450 logical qubits, <500k physical superconducting qubits, ~9 min per key when primed.
//! - arXiv:2612.13694 (Dec 8, 2026), Khattar, Zalcman, Ekera, Babbush, Gidney: pre-key priming
//!   plus a reusable primed fleet, 1 post-key windowed point addition (WPA, ~21 s) per key at
//!   1,457 logical qubits per machine, generalized to Ed25519 / Curve25519.

use serde::Serialize;

/// Solana Alpenglow slot length (200ms, 5 slots per second).
pub const SLOT_DURATION_SECS: f64 = 0.2;
pub const SLOTS_PER_SEC: f64 = 5.0;
pub const SECS_PER_DAY: f64 = 86_400.0;

/// Slots reserved for the SIMD-0782 cutover feature activation itself
/// (flip disable_ed25519_sigverify + enable_pq_registry_recovery at an epoch-free slot boundary).
pub const CUTOVER_ACTIVATION_SLOTS: u64 = 1;

/// Fallback recovery capacity (txs per 200ms slot at a 20% block budget) if no benchmark is available.
pub const DEFAULT_RECOVERY_TXS_PER_SLOT: f64 = 100.0;

/// Default high-value exposed Solana Ed25519 target tiers.
pub const DEFAULT_TARGET_TIERS: [(&str, u64); 3] = [
    ("Top-100 protocol upgrade authorities / treasuries", 100),
    ("Top-1,000 exposed high-value keys", 1_000),
    ("Top-10,000 exposed EOAs", 10_000),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CrqcPresetId {
    Babbush2026_SinglePrimed,
    Khattar2026_ClassicalFleet_n37,
    Khattar2026_QuantumFleet_n13,
    Khattar2026_SlowClock_100x,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrqcPreset {
    pub id: CrqcPresetId,
    pub citation: &'static str,
    pub paper_date: &'static str,
    pub machines: u32,
    pub logical_qubits_per_machine: &'static str,
    pub physical_qubits_note: &'static str,
    pub networking: &'static str,
    pub reusable_primed_state: bool,
    /// Sequential wall-clock seconds to recover one key once the attack is primed.
    pub seconds_per_key: f64,
    pub notes: &'static str,
}

impl CrqcPreset {
    /// Sustained keys per day (86,400 / seconds_per_key). Returns 0.0 for invalid inputs.
    pub fn keys_per_day(&self) -> f64 {
        if self.seconds_per_key.is_finite() && self.seconds_per_key > 0.0 {
            SECS_PER_DAY / self.seconds_per_key
        } else {
            0.0
        }
    }

    /// Seconds to drain targets sequentially. Returns None for invalid seconds_per_key.
    pub fn drain_seconds(&self, targets: u64) -> Option<f64> {
        if self.seconds_per_key.is_finite() && self.seconds_per_key > 0.0 {
            Some(targets as f64 * self.seconds_per_key)
        } else {
            None
        }
    }
}

pub fn presets() -> Vec<CrqcPreset> {
    vec![
        CrqcPreset {
            id: CrqcPresetId::Babbush2026_SinglePrimed,
            citation: "arXiv:2603.28846",
            paper_date: "2026-03-30",
            machines: 1,
            logical_qubits_per_machine: "1,200-1,450",
            physical_qubits_note: "<500k physical superconducting qubits (1 us cycle, 10^-3 error)",
            networking: "none (single machine)",
            reusable_primed_state: false,
            seconds_per_key: 540.0,
            notes: "~9 min per key primed (9-12 min primed, 18-23 min unprimed), ~160 keys/day",
        },
        CrqcPreset {
            id: CrqcPresetId::Khattar2026_ClassicalFleet_n37,
            citation: "arXiv:2612.13694",
            paper_date: "2026-12-08",
            machines: 37,
            logical_qubits_per_machine: "1,457",
            physical_qubits_note: "fast-clock superconducting fleet",
            networking: "classical only (zero quantum networking, Ekera tradeoff + lattice CVP)",
            reusable_primed_state: true,
            seconds_per_key: 21.0,
            notes: "1 post-key WPA (~21 s) per key, reusable primed state, ~4,114 Ed25519 keys/day",
        },
        CrqcPreset {
            id: CrqcPresetId::Khattar2026_QuantumFleet_n13,
            citation: "arXiv:2612.13694",
            paper_date: "2026-12-08",
            machines: 13,
            logical_qubits_per_machine: "1,457",
            physical_qubits_note: "fast-clock superconducting fleet",
            networking: "pre-key quantum links (entangled ahead of time, none needed post-key)",
            reusable_primed_state: true,
            seconds_per_key: 21.0,
            notes: "1 post-key WPA (~21 s), <=41 fleet WPAs (>15x fewer than n=37), ~4,114 keys/day",
        },
        CrqcPreset {
            id: CrqcPresetId::Khattar2026_SlowClock_100x,
            citation: "arXiv:2612.13694",
            paper_date: "2026-12-08",
            machines: 37,
            logical_qubits_per_machine: "1,457",
            physical_qubits_note: "100x slower neutral-atom / ion-trap fleet",
            networking: "classical only",
            reusable_primed_state: true,
            seconds_per_key: 2_100.0,
            notes: "~2,100 s per WPA, ~41.1 keys/day",
        },
    ]
}

#[derive(Debug, Clone, Serialize)]
pub struct DrainRow {
    pub preset: CrqcPresetId,
    pub target_tier: String,
    pub targets: u64,
    pub keys_per_day: f64,
    pub drain_seconds: f64,
    pub drain_hours: f64,
    pub drain_days: f64,
    pub drain_slots_200ms: f64,
    pub cutover_recovery_slots_200ms: u64,
    pub cutover_recovery_seconds: f64,
    /// drain_slots / cutover_recovery_slots (how many times longer the attacker needs).
    pub drain_to_cutover_ratio: f64,
    /// Keys an attacker drains while SIMD-0782 cutover + recovery is still in flight
    /// (only if cutover starts at the moment the CRQC comes online).
    pub keys_lost_during_recovery_window: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimeToDrainReport {
    pub slot_duration_ms: u64,
    pub slots_per_sec: f64,
    pub recovery_scheme: String,
    pub recovery_txs_per_slot: f64,
    pub cutover_activation_slots: u64,
    pub presets: Vec<CrqcPreset>,
    pub rows: Vec<DrainRow>,
}

/// Slots SIMD-0782 needs to activate cutover and land one recovery tx per target.
/// Non-positive or non-finite capacity falls back to DEFAULT_RECOVERY_TXS_PER_SLOT.
pub fn cutover_recovery_slots(targets: u64, recovery_txs_per_slot: f64) -> u64 {
    let cap = if recovery_txs_per_slot.is_finite() && recovery_txs_per_slot >= 1.0 {
        recovery_txs_per_slot.floor()
    } else {
        DEFAULT_RECOVERY_TXS_PER_SLOT
    };
    CUTOVER_ACTIVATION_SLOTS.saturating_add((targets as f64 / cap).ceil() as u64)
}

pub fn compute_time_to_drain(
    tiers: &[(&str, u64)],
    recovery_scheme: &str,
    recovery_txs_per_slot: f64,
) -> TimeToDrainReport {
    let all = presets();
    let mut rows = Vec::with_capacity(all.len() * tiers.len());
    for p in &all {
        for (label, targets) in tiers {
            let drain_s = p.drain_seconds(*targets).unwrap_or(f64::INFINITY);
            let rec_slots = cutover_recovery_slots(*targets, recovery_txs_per_slot);
            let rec_s = rec_slots as f64 * SLOT_DURATION_SECS;
            let drain_slots = drain_s * SLOTS_PER_SEC;
            let ratio = if rec_slots > 0 { drain_slots / rec_slots as f64 } else { 0.0 };
            let lost = if p.seconds_per_key > 0.0 {
                (rec_s / p.seconds_per_key).floor().min(*targets as f64)
            } else {
                0.0
            };
            rows.push(DrainRow {
                preset: p.id,
                target_tier: label.to_string(),
                targets: *targets,
                keys_per_day: round2(p.keys_per_day()),
                drain_seconds: round2(drain_s),
                drain_hours: round2(drain_s / 3_600.0),
                drain_days: round2(drain_s / SECS_PER_DAY),
                drain_slots_200ms: drain_slots.round(),
                cutover_recovery_slots_200ms: rec_slots,
                cutover_recovery_seconds: round2(rec_s),
                drain_to_cutover_ratio: round2(ratio),
                keys_lost_during_recovery_window: lost,
            });
        }
    }
    TimeToDrainReport {
        slot_duration_ms: 200,
        slots_per_sec: SLOTS_PER_SEC,
        recovery_scheme: recovery_scheme.to_string(),
        recovery_txs_per_slot: recovery_txs_per_slot.max(0.0),
        cutover_activation_slots: CUTOVER_ACTIVATION_SLOTS,
        presets: all,
        rows,
    }
}

fn round2(v: f64) -> f64 {
    if v.is_finite() {
        (v * 100.0).round() / 100.0
    } else {
        v
    }
}

pub fn print_report(r: &TimeToDrainReport) {
    println!("\n[Phase 5] CRQC Time-to-Drain vs SIMD-0782 Emergency Cutover (200ms slots, 5 slots/s)");
    println!(
        "  Recovery capacity: {:.0} {} recovery txs per slot (20% block budget), +{} activation slot",
        r.recovery_txs_per_slot, r.recovery_scheme, r.cutover_activation_slots
    );
    for p in &r.presets {
        println!(
            "  {:?} ({}): {} machine(s), {} logical qubits, {:.0} s/key, {:.1} keys/day",
            p.id, p.citation, p.machines, p.logical_qubits_per_machine, p.seconds_per_key, p.keys_per_day()
        );
    }
    println!(
        "  {:<32} {:>7} {:>11} {:>9} {:>13} {:>10} {:>12}",
        "preset", "targets", "drain_h", "drain_d", "drain_slots", "cut_slots", "ratio"
    );
    for row in &r.rows {
        println!(
            "  {:<32} {:>7} {:>11.2} {:>9.2} {:>13.0} {:>10} {:>11.0}x",
            format!("{:?}", row.preset),
            row.targets,
            row.drain_hours,
            row.drain_days,
            row.drain_slots_200ms,
            row.cutover_recovery_slots_200ms,
            row.drain_to_cutover_ratio
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(id: CrqcPresetId) -> CrqcPreset {
        presets().into_iter().find(|p| p.id == id).unwrap()
    }

    #[test]
    fn preset_keys_per_day_match_papers() {
        assert_eq!(get(CrqcPresetId::Babbush2026_SinglePrimed).keys_per_day(), 160.0);
        let k37 = get(CrqcPresetId::Khattar2026_ClassicalFleet_n37).keys_per_day();
        assert!((k37 - 4_114.2857).abs() < 0.01);
        let k13 = get(CrqcPresetId::Khattar2026_QuantumFleet_n13).keys_per_day();
        assert_eq!(k13, k37);
        let slow = get(CrqcPresetId::Khattar2026_SlowClock_100x).keys_per_day();
        assert!((slow - 41.14).abs() < 0.01);
        assert!((k37 / slow - 100.0).abs() < 1e-9);
    }

    #[test]
    fn preset_metadata() {
        let all = presets();
        assert_eq!(all.len(), 4);
        assert_eq!(get(CrqcPresetId::Khattar2026_ClassicalFleet_n37).machines, 37);
        assert_eq!(get(CrqcPresetId::Khattar2026_QuantumFleet_n13).machines, 13);
        assert!(all.iter().filter(|p| p.citation == "arXiv:2612.13694").count() == 3);
    }

    #[test]
    fn drain_math_top_10k() {
        let r = compute_time_to_drain(&DEFAULT_TARGET_TIERS, "ML-DSA-44", 1_000.0);
        let row = r.rows.iter().find(|x| x.preset == CrqcPresetId::Khattar2026_ClassicalFleet_n37 && x.targets == 10_000).unwrap();
        assert_eq!(row.drain_seconds, 210_000.0);
        assert!((row.drain_hours - 58.33).abs() < 0.01);
        assert_eq!(row.drain_slots_200ms, 1_050_000.0);
        assert_eq!(row.cutover_recovery_slots_200ms, 11);
        assert_eq!(row.cutover_recovery_seconds, 2.2);
        assert_eq!(row.keys_lost_during_recovery_window, 0.0);
        assert_eq!(r.rows.len(), 12);
    }

    #[test]
    fn cutover_slots_edge_cases_no_panic() {
        assert_eq!(cutover_recovery_slots(0, 500.0), 1);
        assert_eq!(cutover_recovery_slots(1, 500.0), 2);
        assert_eq!(cutover_recovery_slots(100, 0.0), 2);
        assert_eq!(cutover_recovery_slots(100, f64::NAN), 2);
        assert_eq!(cutover_recovery_slots(100, -5.0), 2);
        assert_eq!(cutover_recovery_slots(100, f64::INFINITY), 2);
        let r = compute_time_to_drain(&[("zero", 0)], "x", 0.0);
        assert!(r.rows.iter().all(|x| x.drain_seconds == 0.0 && x.keys_lost_during_recovery_window == 0.0));
        let r = compute_time_to_drain(&[], "x", 1.0);
        assert!(r.rows.is_empty());
        let r = compute_time_to_drain(&[("max", u64::MAX)], "x", 1.0);
        assert_eq!(r.rows.len(), 4);
    }

    #[test]
    fn invalid_preset_is_safe() {
        let mut p = get(CrqcPresetId::Babbush2026_SinglePrimed);
        p.seconds_per_key = 0.0;
        assert_eq!(p.keys_per_day(), 0.0);
        assert!(p.drain_seconds(10).is_none());
        p.seconds_per_key = f64::NAN;
        assert_eq!(p.keys_per_day(), 0.0);
    }

    #[test]
    fn json_serialization() {
        let r = compute_time_to_drain(&DEFAULT_TARGET_TIERS, "ML-DSA-44", 250.0);
        let j = serde_json::to_string(&r).unwrap();
        assert!(j.contains("\"Khattar2026_ClassicalFleet_n37\""));
        assert!(j.contains("\"slot_duration_ms\":200"));
        assert!(j.contains("arXiv:2603.28846"));
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["rows"].as_array().unwrap().len(), 12);
        assert_eq!(v["presets"].as_array().unwrap().len(), 4);
    }
}
