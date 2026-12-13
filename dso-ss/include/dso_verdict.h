/* dense-superoptimizer - deterministic verdict engine (from accretion 0.0.11).
 *
 * Decides promote / reject / inconclusive from measured samples and rules
 * written down before the measurement. No model is consulted. The same input
 * and seed give the same report, byte for byte.
 *
 * Input: {"metrics": {name: {"baseline": [...], "candidate": [...],
 *         "lower_is_better": true, "paired": true}},
 *         "rules": {"promote": [{metric, stat, op, value}], "reject": [...]},
 *         "bootstrap": {"iterations": 2000, "seed": 1, "confidence": 0.95}}
 *
 * Verdict: reject if any reject rule passes; otherwise promote if there is at
 * least one promote rule and all pass; otherwise inconclusive. A rule naming
 * a missing metric or statistic is an error. Statistics per metric are those
 * of docs/VERDICT.md (improvement_pct is positive when the candidate is
 * better). ci_low_pct / ci_high_pct bound the declared estimator,
 * estimate_pct, whose name is in estimator: for a paired metric the median
 * of the per-pair improvements (pair_median_improvement_pct), for an
 * unpaired one the change between the two medians (improvement_pct). The
 * two need not agree on paired data; a summary that shows an interval shows
 * estimate_pct with it. */
#ifndef DSO_VERDICT_H
#define DSO_VERDICT_H

#include "cJSON.h"
#include "dso_common.h"

/* the unchanged statistical component has its own compatibility version */
#define DSO_VERDICT_VERSION "0.0.3"
#define DSO_VERDICT_ENGINE "dense-superoptimizer-verdict/" DSO_VERDICT_VERSION " (accretion-verdict 0.0.11)"
#define DSO_VERDICT_MAX_SAMPLES 1000000
#define DSO_VERDICT_MAX_ITERATIONS 100000
#define DSO_VERDICT_DEFAULT_ITERATIONS 2000
#define DSO_VERDICT_DEFAULT_SEED 1
#define DSO_VERDICT_DEFAULT_CONFIDENCE 0.95
/* The statistic estimate_pct equals, named in each metric's "estimator". */
#define DSO_VERDICT_PAIRED_ESTIMATOR "pair_median_improvement_pct"
#define DSO_VERDICT_UNPAIRED_ESTIMATOR "improvement_pct"

/* On success *report is a new object; the caller deletes it. */
int dso_verdict_evaluate(const cJSON *input, cJSON **report, dso_error *err);

/* Linear-interpolated percentile (p in [0,1]) of a sorted array. */
double dso_percentile_sorted(const double *sorted, size_t n, double p);

#endif
