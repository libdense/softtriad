/* dense-superoptimizer - deterministic verdict engine (from accretion 0.0.11 dso_verdict; see dso_verdict.h). */
#define _POSIX_C_SOURCE 200809L

#include "dso_verdict.h"
#include "dso_json.h"

#include <math.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

typedef struct dso_samples {
    double *values;
    size_t count;
} dso_samples;

typedef struct dso_rng {
    uint64_t state;
} dso_rng;

static uint64_t dso_rng_next(dso_rng *rng)
{
    uint64_t z = (rng->state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

/* Unbiased index in [0, n) by rejection. */
static size_t dso_rng_index(dso_rng *rng, size_t n)
{
    uint64_t limit = UINT64_MAX - (UINT64_MAX % (uint64_t)n);
    uint64_t value;
    do {
        value = dso_rng_next(rng);
    } while (value >= limit);
    return (size_t)(value % (uint64_t)n);
}

static int dso_double_compare(const void *a, const void *b)
{
    double x = 0.0;
    double y = 0.0;
    memcpy(&x, a, sizeof(x));
    memcpy(&y, b, sizeof(y));
    return (x > y) - (x < y);
}

double dso_percentile_sorted(const double *sorted, size_t n, double p)
{
    double h;
    size_t lo;
    double frac;
    if (n == 0) {
        return NAN;
    }
    if (n == 1 || p <= 0.0) {
        return sorted[0];
    }
    if (p >= 1.0) {
        return sorted[n - 1];
    }
    h = (double)(n - 1) * p;
    lo = (size_t)floor(h);
    frac = h - (double)lo;
    if (lo + 1 >= n) {
        return sorted[n - 1];
    }
    return sorted[lo] + frac * (sorted[lo + 1] - sorted[lo]);
}

/* Wirth's selection: k-th smallest (0-based), reorders the array. */
static double dso_select(double *values, size_t n, size_t k_index)
{
    int64_t l = 0;
    int64_t m = (int64_t)n - 1;
    int64_t k = (int64_t)k_index;
    while (l < m) {
        double x = values[k];
        int64_t i = l;
        int64_t j = m;
        do {
            while (values[i] < x) {
                i++;
            }
            while (x < values[j]) {
                j--;
            }
            if (i <= j) {
                double t = values[i];
                values[i] = values[j];
                values[j] = t;
                i++;
                j--;
            }
        } while (i <= j);
        if (j < k) {
            l = i;
        }
        if (k < i) {
            m = j;
        }
    }
    return values[k];
}

/* Median with the same interpolation as dso_percentile_sorted(p=0.5). */
static double dso_median_inplace(double *values, size_t n)
{
    size_t mid = (n - 1) / 2;
    double a = dso_select(values, n, mid);
    if ((n - 1) % 2 == 0) {
        return a;
    }
    {
        double b = dso_select(values, n, mid + 1);
        return a + 0.5 * (b - a);
    }
}

static int dso_load_samples(const cJSON *metric, const char *key, const char *name, dso_samples *out, dso_error *err)
{
    const cJSON *array = cJSON_GetObjectItemCaseSensitive(metric, key);
    const cJSON *item;
    size_t n;
    size_t i = 0;
    if (!cJSON_IsArray(array)) {
        return dso_fail(err, "metric '%s' needs a '%s' array", name, key);
    }
    n = (size_t)cJSON_GetArraySize(array);
    if (n == 0 || n > DSO_VERDICT_MAX_SAMPLES) {
        return dso_fail(err, "metric '%s' %s needs 1..%d samples", name, key,
                        DSO_VERDICT_MAX_SAMPLES);
    }
    out->values = malloc(n * sizeof(double));
    if (out->values == NULL) {
        return dso_fail(err, "out of memory");
    }
    cJSON_ArrayForEach(item, array)
    {
        if (!cJSON_IsNumber(item) || !isfinite(item->valuedouble)) {
            free(out->values);
            out->values = NULL;
            return dso_fail(err, "metric '%s' %s has a non-finite or non-number sample", name,
                            key);
        }
        out->values[i++] = item->valuedouble;
    }
    out->count = n;
    return 0;
}

static double dso_pct_change(double base, double value)
{
    return (value - base) / base * 100.0;
}

/* Improvement in percent where positive always means better. */
static double dso_improvement(double base, double value, bool lower_is_better)
{
    double change = dso_pct_change(base, value);
    return lower_is_better ? -change : change;
}

typedef struct dso_boot_config {
    int64_t iterations;
    uint64_t seed;
    double confidence;
} dso_boot_config;

static int dso_metric_stats(const char *name, const cJSON *metric, const dso_boot_config *boot, cJSON *out,
                            dso_error *err)
{
    dso_samples base = {NULL, 0};
    dso_samples cand = {NULL, 0};
    double *sorted_base = NULL;
    double *sorted_cand = NULL;
    double *scratch_a = NULL;
    double *scratch_b = NULL;
    double *boot_values = NULL;
    double *pairs = NULL;
    bool lower_is_better = true;
    bool paired = false;
    double base_p50;
    double cand_p50;
    double sum_b = 0.0;
    double sum_c = 0.0;
    size_t i;
    int64_t it;
    dso_rng rng;
    int rc = -1;

    if (!cJSON_IsObject(metric)) {
        return dso_fail(err, "metric '%s' must be an object", name);
    }
    if (dso_json_opt_bool(metric, "lower_is_better", true, &lower_is_better, err) != 0 ||
        dso_json_opt_bool(metric, "paired", false, &paired, err) != 0 ||
        dso_load_samples(metric, "baseline", name, &base, err) != 0 ||
        dso_load_samples(metric, "candidate", name, &cand, err) != 0) {
        goto done;
    }
    if (paired && base.count != cand.count) {
        (void)dso_fail(err, "metric '%s' is paired but has %zu baseline and %zu candidate samples",
                       name, base.count, cand.count);
        goto done;
    }
    sorted_base = malloc(base.count * sizeof(double));
    sorted_cand = malloc(cand.count * sizeof(double));
    scratch_a = malloc((base.count > cand.count ? base.count : cand.count) * sizeof(double));
    scratch_b = malloc(cand.count * sizeof(double));
    boot_values = malloc((size_t)boot->iterations * sizeof(double));
    if (sorted_base == NULL || sorted_cand == NULL || scratch_a == NULL || scratch_b == NULL || boot_values == NULL) {
        (void)dso_fail(err, "out of memory");
        goto done;
    }
    memcpy(sorted_base, base.values, base.count * sizeof(double));
    memcpy(sorted_cand, cand.values, cand.count * sizeof(double));
    qsort(sorted_base, base.count, sizeof(double), dso_double_compare);
    qsort(sorted_cand, cand.count, sizeof(double), dso_double_compare);
    for (i = 0; i < base.count; ++i) {
        sum_b += base.values[i];
    }
    for (i = 0; i < cand.count; ++i) {
        sum_c += cand.values[i];
    }
    base_p50 = dso_percentile_sorted(sorted_base, base.count, 0.50);
    cand_p50 = dso_percentile_sorted(sorted_cand, cand.count, 0.50);
    if (base_p50 == 0.0 || dso_percentile_sorted(sorted_base, base.count, 0.95) == 0.0 ||
        dso_percentile_sorted(sorted_base, base.count, 0.99) == 0.0 || sum_b == 0.0) {
        (void)dso_fail(err, "metric '%s' baseline statistics must be non-zero for percent changes",
                       name);
        goto done;
    }

    cJSON_AddNumberToObject(out, "n_baseline", (double)base.count);
    cJSON_AddNumberToObject(out, "n_candidate", (double)cand.count);
    cJSON_AddBoolToObject(out, "lower_is_better", lower_is_better);
    cJSON_AddBoolToObject(out, "paired", paired);
    cJSON_AddNumberToObject(out, "baseline_p50", base_p50);
    cJSON_AddNumberToObject(out, "baseline_p95", dso_percentile_sorted(sorted_base, base.count, 0.95));
    cJSON_AddNumberToObject(out, "baseline_p99", dso_percentile_sorted(sorted_base, base.count, 0.99));
    cJSON_AddNumberToObject(out, "baseline_mean", sum_b / (double)base.count);
    cJSON_AddNumberToObject(out, "candidate_p50", cand_p50);
    cJSON_AddNumberToObject(out, "candidate_p95", dso_percentile_sorted(sorted_cand, cand.count, 0.95));
    cJSON_AddNumberToObject(out, "candidate_p99", dso_percentile_sorted(sorted_cand, cand.count, 0.99));
    cJSON_AddNumberToObject(out, "candidate_mean", sum_c / (double)cand.count);
    cJSON_AddNumberToObject(out, "median_delta_pct", dso_pct_change(base_p50, cand_p50));
    cJSON_AddNumberToObject(out, "p95_delta_pct",
                            dso_pct_change(dso_percentile_sorted(sorted_base, base.count, 0.95),
                                           dso_percentile_sorted(sorted_cand, cand.count, 0.95)));
    cJSON_AddNumberToObject(out, "p99_delta_pct",
                            dso_pct_change(dso_percentile_sorted(sorted_base, base.count, 0.99),
                                           dso_percentile_sorted(sorted_cand, cand.count, 0.99)));
    cJSON_AddNumberToObject(out, "mean_delta_pct",
                            dso_pct_change(sum_b / (double)base.count, sum_c / (double)cand.count));
    cJSON_AddNumberToObject(out, "improvement_pct", dso_improvement(base_p50, cand_p50, lower_is_better));
    cJSON_AddNumberToObject(out, "p95_improvement_pct",
                            dso_improvement(dso_percentile_sorted(sorted_base, base.count, 0.95),
                                            dso_percentile_sorted(sorted_cand, cand.count, 0.95), lower_is_better));
    cJSON_AddNumberToObject(out, "p99_improvement_pct",
                            dso_improvement(dso_percentile_sorted(sorted_base, base.count, 0.99),
                                            dso_percentile_sorted(sorted_cand, cand.count, 0.99), lower_is_better));

    rng.state = boot->seed;
    if (paired) {
        size_t improved = 0;
        pairs = malloc(base.count * sizeof(double));
        if (pairs == NULL) {
            (void)dso_fail(err, "out of memory");
            goto done;
        }
        for (i = 0; i < base.count; ++i) {
            if (base.values[i] == 0.0) {
                (void)dso_fail(err, "metric '%s' pair %zu has a zero baseline", name, i);
                goto done;
            }
            pairs[i] = dso_improvement(base.values[i], cand.values[i], lower_is_better);
            if (pairs[i] > 0.0) {
                improved++;
            }
        }
        memcpy(scratch_a, pairs, base.count * sizeof(double));
        cJSON_AddNumberToObject(out, "n_pairs", (double)base.count);
        cJSON_AddNumberToObject(out, "share_improved", (double)improved / (double)base.count);
        {
            double pair_median = dso_median_inplace(scratch_a, base.count);
            cJSON_AddNumberToObject(out, "pair_median_improvement_pct", pair_median);
            /* the bootstrap below resamples pairs and takes this median, so
             * this is the estimate its interval bounds */
            cJSON_AddStringToObject(out, "estimator", DSO_VERDICT_PAIRED_ESTIMATOR);
            cJSON_AddNumberToObject(out, "estimate_pct", pair_median);
        }
        for (it = 0; it < boot->iterations; ++it) {
            for (i = 0; i < base.count; ++i) {
                scratch_a[i] = pairs[dso_rng_index(&rng, base.count)];
            }
            boot_values[it] = dso_median_inplace(scratch_a, base.count);
        }
    } else {
        /* unpaired: the bootstrap compares the two medians, which is what
         * improvement_pct is */
        cJSON_AddStringToObject(out, "estimator", DSO_VERDICT_UNPAIRED_ESTIMATOR);
        cJSON_AddNumberToObject(out, "estimate_pct", dso_improvement(base_p50, cand_p50, lower_is_better));
        for (it = 0; it < boot->iterations; ++it) {
            double mb;
            double mc;
            for (i = 0; i < base.count; ++i) {
                scratch_a[i] = base.values[dso_rng_index(&rng, base.count)];
            }
            mb = dso_median_inplace(scratch_a, base.count);
            for (i = 0; i < cand.count; ++i) {
                scratch_b[i] = cand.values[dso_rng_index(&rng, cand.count)];
            }
            mc = dso_median_inplace(scratch_b, cand.count);
            boot_values[it] = mb == 0.0 ? 0.0 : dso_improvement(mb, mc, lower_is_better);
        }
    }
    qsort(boot_values, (size_t)boot->iterations, sizeof(double), dso_double_compare);
    {
        double tail = (1.0 - boot->confidence) / 2.0;
        cJSON_AddNumberToObject(out, "ci_low_pct", dso_percentile_sorted(boot_values, (size_t)boot->iterations, tail));
        cJSON_AddNumberToObject(out, "ci_high_pct",
                                dso_percentile_sorted(boot_values, (size_t)boot->iterations, 1.0 - tail));
    }
    rc = 0;
done:
    free(base.values);
    free(cand.values);
    free(sorted_base);
    free(sorted_cand);
    free(scratch_a);
    free(scratch_b);
    free(boot_values);
    free(pairs);
    return rc;
}

static int dso_rule_compare(const char *op, double actual, double value, bool *pass, dso_error *err)
{
    if (strcmp(op, "<") == 0) {
        *pass = actual < value;
    } else if (strcmp(op, "<=") == 0) {
        *pass = actual <= value;
    } else if (strcmp(op, ">") == 0) {
        *pass = actual > value;
    } else if (strcmp(op, ">=") == 0) {
        *pass = actual >= value;
    } else if (strcmp(op, "==") == 0) {
        *pass = actual == value;
    } else {
        return dso_fail(err, "unknown rule op '%s' (use < <= > >= ==)", op);
    }
    return 0;
}

static int dso_rule_set(const cJSON *rules, const char *set_name, const cJSON *metrics_out, cJSON *rule_results,
                        int *passed, int *total, dso_error *err)
{
    const cJSON *set = cJSON_GetObjectItemCaseSensitive(rules, set_name);
    const cJSON *rule;
    *passed = 0;
    *total = 0;
    if (set == NULL || cJSON_IsNull(set)) {
        return 0;
    }
    if (!cJSON_IsArray(set)) {
        return dso_fail(err, "rules.%s must be an array", set_name);
    }
    cJSON_ArrayForEach(rule, set)
    {
        const char *metric;
        const char *stat;
        const char *op;
        double value;
        const cJSON *stats;
        const cJSON *actual;
        bool pass = false;
        cJSON *entry;
        if (!cJSON_IsObject(rule) || dso_json_req_str(rule, "metric", &metric, err) != 0 ||
            dso_json_req_str(rule, "stat", &stat, err) != 0 || dso_json_req_str(rule, "op", &op, err) != 0) {
            return dso_fail(err, "each rule needs metric, stat, op, value");
        }
        if (!cJSON_IsNumber(cJSON_GetObjectItemCaseSensitive(rule, "value"))) {
            return dso_fail(err, "rule on '%s.%s' needs a numeric value", metric, stat);
        }
        value = cJSON_GetObjectItemCaseSensitive(rule, "value")->valuedouble;
        stats = cJSON_GetObjectItemCaseSensitive(metrics_out, metric);
        if (stats == NULL) {
            return dso_fail(err, "rule names unknown metric '%s'", metric);
        }
        actual = cJSON_GetObjectItemCaseSensitive(stats, stat);
        if (!cJSON_IsNumber(actual)) {
            return dso_fail(err, "metric '%s' has no numeric stat '%s'", metric, stat);
        }
        if (dso_rule_compare(op, actual->valuedouble, value, &pass, err) != 0) {
            return -1;
        }
        entry = cJSON_CreateObject();
        cJSON_AddStringToObject(entry, "set", set_name);
        cJSON_AddStringToObject(entry, "metric", metric);
        cJSON_AddStringToObject(entry, "stat", stat);
        cJSON_AddStringToObject(entry, "op", op);
        cJSON_AddNumberToObject(entry, "value", value);
        cJSON_AddNumberToObject(entry, "actual", actual->valuedouble);
        cJSON_AddBoolToObject(entry, "pass", pass);
        cJSON_AddItemToArray(rule_results, entry);
        (*total)++;
        if (pass) {
            (*passed)++;
        }
    }
    return 0;
}

int dso_verdict_evaluate(const cJSON *input, cJSON **report, dso_error *err)
{
    const cJSON *metrics;
    const cJSON *rules;
    const cJSON *bootstrap;
    const cJSON *metric;
    dso_boot_config boot = {DSO_VERDICT_DEFAULT_ITERATIONS, DSO_VERDICT_DEFAULT_SEED, DSO_VERDICT_DEFAULT_CONFIDENCE};
    cJSON *out;
    cJSON *metrics_out;
    cJSON *rule_results;
    int promote_passed;
    int promote_total;
    int reject_passed;
    int reject_total;
    const char *verdict;
    *report = NULL;
    if (!cJSON_IsObject(input)) {
        return dso_fail(err, "verdict input must be an object");
    }
    metrics = cJSON_GetObjectItemCaseSensitive(input, "metrics");
    rules = cJSON_GetObjectItemCaseSensitive(input, "rules");
    if (!cJSON_IsObject(metrics) || cJSON_GetArraySize(metrics) == 0) {
        return dso_fail(err, "verdict input needs a non-empty 'metrics' object");
    }
    if (!cJSON_IsObject(rules)) {
        return dso_fail(err, "verdict input needs a 'rules' object with promote/reject arrays");
    }
    if (dso_json_opt_object(input, "bootstrap", &bootstrap, err) != 0) {
        return -1;
    }
    if (bootstrap != NULL) {
        int64_t seed;
        if (dso_json_opt_i64(bootstrap, "iterations", boot.iterations, &boot.iterations, err) != 0 ||
            dso_json_opt_i64(bootstrap, "seed", (int64_t)boot.seed, &seed, err) != 0 ||
            dso_json_opt_num(bootstrap, "confidence", boot.confidence, &boot.confidence, err) != 0) {
            return -1;
        }
        boot.seed = (uint64_t)seed;
    }
    if (boot.iterations < 1 || boot.iterations > DSO_VERDICT_MAX_ITERATIONS) {
        return dso_fail(err, "bootstrap.iterations must be 1..%d", DSO_VERDICT_MAX_ITERATIONS);
    }
    if (!(boot.confidence > 0.0 && boot.confidence < 1.0)) {
        return dso_fail(err, "bootstrap.confidence must be in (0, 1)");
    }
    out = cJSON_CreateObject();
    cJSON_AddStringToObject(out, "engine", DSO_VERDICT_ENGINE);
    metrics_out = cJSON_AddObjectToObject(out, "metrics");
    cJSON_ArrayForEach(metric, metrics)
    {
        cJSON *stats = cJSON_CreateObject();
        if (dso_metric_stats(metric->string, metric, &boot, stats, err) != 0) {
            cJSON_Delete(stats);
            cJSON_Delete(out);
            return -1;
        }
        cJSON_AddItemToObject(metrics_out, metric->string, stats);
    }
    rule_results = cJSON_AddArrayToObject(out, "rules");
    if (dso_rule_set(rules, "reject", metrics_out, rule_results, &reject_passed, &reject_total, err) != 0 ||
        dso_rule_set(rules, "promote", metrics_out, rule_results, &promote_passed, &promote_total, err) != 0) {
        cJSON_Delete(out);
        return -1;
    }
    if (reject_passed > 0) {
        verdict = "reject";
    } else if (promote_total > 0 && promote_passed == promote_total) {
        verdict = "promote";
    } else {
        verdict = "inconclusive";
    }
    cJSON_AddStringToObject(out, "verdict", verdict);
    {
        cJSON *boot_out = cJSON_AddObjectToObject(out, "bootstrap");
        cJSON_AddNumberToObject(boot_out, "iterations", (double)boot.iterations);
        cJSON_AddNumberToObject(boot_out, "seed", (double)boot.seed);
        cJSON_AddNumberToObject(boot_out, "confidence", boot.confidence);
    }
    *report = out;
    return 0;
}
