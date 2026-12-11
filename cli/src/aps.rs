use crate::json::{escape_str, join_json_array};

#[derive(Debug, Clone)]
pub struct ApsPartitionInput {
    pub name: String,
    pub budget_pct: f64,
    pub critical_ms: f64,
    pub demand_pct: f64,
    pub is_safety_critical: bool,
}

#[derive(Debug, Clone)]
pub struct ApsPartitionResult {
    pub name: String,
    pub budget_pct: f64,
    pub demand_pct: f64,
    pub granted_aps_pct: f64,
    pub granted_fair_pct: f64,
    pub critical_ms: f64,
    pub aps_deadline_met: bool,
    pub fair_deadline_met: bool,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct ApsSimulation {
    pub total_budget_pct: f64,
    pub total_demand_pct: f64,
    pub overload: bool,
    pub valid_config: bool,
    pub partitions: Vec<ApsPartitionResult>,
    pub c_snippet: String,
}

impl ApsSimulation {
    pub fn to_json(&self) -> String {
        let parts: Vec<String> = self
            .partitions
            .iter()
            .map(|p| {
                format!(
                    "{{\"name\":{},\"budget_pct\":{:.1},\"demand_pct\":{:.1},\"granted_aps_pct\":{:.1},\"granted_fair_pct\":{:.1},\"critical_ms\":{:.1},\"aps_deadline_met\":{},\"fair_deadline_met\":{},\"status\":{}}}",
                    escape_str(&p.name),
                    p.budget_pct,
                    p.demand_pct,
                    p.granted_aps_pct,
                    p.granted_fair_pct,
                    p.critical_ms,
                    p.aps_deadline_met,
                    p.fair_deadline_met,
                    escape_str(&p.status)
                )
            })
            .collect();

        format!(
            "{{\"total_budget_pct\":{:.1},\"total_demand_pct\":{:.1},\"overload\":{},\"valid_config\":{},\"partitions\":{},\"c_snippet\":{}}}",
            self.total_budget_pct,
            self.total_demand_pct,
            self.overload,
            self.valid_config,
            join_json_array(&parts),
            escape_str(&self.c_snippet)
        )
    }

    pub fn format_human(&self) -> String {
        let mut out = String::new();
        out.push_str("=== QScope QNX 8.0 Adaptive Partitioning (APS) Simulation ===\n");
        out.push_str(&format!(
            "Total Budget: {:.1}% | Total Demand: {:.1}% | Overload: {}\n\n",
            self.total_budget_pct,
            self.total_demand_pct,
            if self.overload { "YES (APS guarantees active)" } else { "NO (free-time sharing active)" }
        ));
        out.push_str(&format!(
            "  {:<20} {:>8} {:>8} {:>10} {:>10} {:>10}\n",
            "Partition", "Budget", "Demand", "QNX APS", "Non-APS", "Status"
        ));
        for p in &self.partitions {
            out.push_str(&format!(
                "  {:<20} {:>7.1}% {:>7.1}% {:>9.1}% {:>9.1}% {:>10}\n",
                p.name, p.budget_pct, p.demand_pct, p.granted_aps_pct, p.granted_fair_pct, p.status
            ));
        }
        out
    }
}

/// Simulates QNX 8.0 Adaptive Partitioning Scheduler (APS) CPU allocation under normal and overload conditions.
/// Under overload (>100% total demand), QNX APS guarantees every partition at least min(demand, budget),
/// redistributing any unused budget from under-budget partitions to overloaded ones.
pub fn simulate_aps(inputs: &[ApsPartitionInput]) -> ApsSimulation {
    let total_budget: f64 = inputs.iter().map(|p| p.budget_pct).sum();
    let total_demand: f64 = inputs.iter().map(|p| p.demand_pct).sum();
    let overload = total_demand > 100.0;
    let valid_config = (total_budget - 100.0).abs() <= 0.5 && inputs.iter().all(|p| p.budget_pct >= 0.0);

    // Phase 1: Under QNX APS, each partition first receives min(demand, budget)
    let mut granted_aps: Vec<f64> = inputs.iter().map(|p| p.demand_pct.min(p.budget_pct)).collect();
    let used: f64 = granted_aps.iter().sum();
    let mut spare = (100.0 - used).max(0.0);

    // Phase 2: Distribute spare CPU (free time) proportionally to partitions still needing more CPU
    let unmet: Vec<f64> = inputs
        .iter()
        .enumerate()
        .map(|(i, p)| (p.demand_pct - granted_aps[i]).max(0.0))
        .collect();
    let total_unmet: f64 = unmet.iter().sum();
    if spare > 0.0 && total_unmet > 0.0 {
        for (i, u) in unmet.iter().enumerate() {
            let bonus = (spare * (*u / total_unmet)).min(*u);
            granted_aps[i] += bonus;
        }
        spare = (100.0 - granted_aps.iter().sum::<f64>()).max(0.0);
        let _ = spare;
    }

    // Compare against a non-partitioned fair-share scheduler (where runaway load starves critical tasks)
    let mut results = Vec::new();
    for (i, p) in inputs.iter().enumerate() {
        let g_aps = granted_aps[i];
        let g_fair = if total_demand > 100.0 {
            (p.demand_pct / total_demand) * 100.0
        } else {
            p.demand_pct
        };
        let required = p.demand_pct.min(p.budget_pct);
        let aps_met = g_aps + 0.01 >= required;
        let fair_met = g_fair + 0.01 >= required;
        let status = if !aps_met {
            "STARVED".to_string()
        } else if overload && p.is_safety_critical && !fair_met {
            "PROTECTED".to_string()
        } else if p.demand_pct > p.budget_pct && overload {
            "THROTTLED".to_string()
        } else {
            "HEALTHY".to_string()
        };

        results.push(ApsPartitionResult {
            name: p.name.clone(),
            budget_pct: p.budget_pct,
            demand_pct: p.demand_pct,
            granted_aps_pct: g_aps,
            granted_fair_pct: g_fair,
            critical_ms: p.critical_ms,
            aps_deadline_met: aps_met,
            fair_deadline_met: fair_met,
            status,
        });
    }

    let mut c_snippet = String::from(
        "/* QNX 8.0 Adaptive Partitioning (APS) Setup — <sys/sched_aps.h> */\n#include <sys/sched_aps.h>\n#include <sys/neutrino.h>\n\nvoid configure_qnx8_aps(void) {\n    sched_aps_create_parms p;\n",
    );
    for inp in inputs {
        c_snippet.push_str(&format!(
            "    APS_INIT_DATA(&p);\n    p.name = \"{}\";\n    p.budget_percent = {};\n    p.critical_budget_ms = {};\n    SchedCtl(SCHED_APS_CREATE_PARTITION, &p, sizeof(p));\n\n",
            inp.name,
            inp.budget_pct.round() as u32,
            inp.critical_ms.round() as u32
        ));
    }
    c_snippet.push_str("}\n");

    ApsSimulation {
        total_budget_pct: total_budget,
        total_demand_pct: total_demand,
        overload,
        valid_config,
        partitions: results,
        c_snippet,
    }
}

pub fn default_adas_scenario(runaway_ota: bool) -> Vec<ApsPartitionInput> {
    vec![
        ApsPartitionInput {
            name: "safety_brake".to_string(),
            budget_pct: 40.0,
            critical_ms: 15.0,
            demand_pct: 36.0,
            is_safety_critical: true,
        },
        ApsPartitionInput {
            name: "lidar_perception".to_string(),
            budget_pct: 35.0,
            critical_ms: 10.0,
            demand_pct: 32.0,
            is_safety_critical: true,
        },
        ApsPartitionInput {
            name: "ota_infotainment".to_string(),
            budget_pct: 25.0,
            critical_ms: 0.0,
            demand_pct: if runaway_ota { 140.0 } else { 20.0 },
            is_safety_critical: false,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aps_protects_safety_partition_under_runaway_overload() {
        let sim = simulate_aps(&default_adas_scenario(true));
        assert!(sim.overload);
        assert!(sim.valid_config);
        let brake = sim.partitions.iter().find(|p| p.name == "safety_brake").unwrap();
        assert!(brake.aps_deadline_met);
        assert!(!brake.fair_deadline_met);
        assert_eq!(brake.status, "PROTECTED");
        assert!(brake.granted_aps_pct >= 36.0);
    }
}
