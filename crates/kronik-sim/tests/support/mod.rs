use std::ops::RangeInclusive;

fn selection(single: Option<&str>, range: Option<&str>, defaults: u64) -> RangeInclusive<u64> {
    match (single, range) {
        (None, None) => 0..=defaults - 1,
        (Some(s), None) => {
            let seed = s.parse().expect("KRONIK_SIM_SEED must be a u64");
            seed..=seed
        }
        (None, Some(s)) => {
            let (start, end) = s.split_once("..").expect("KRONIK_SIM_SEEDS must be A..B");
            let start: u64 = start.parse().expect("invalid start of KRONIK_SIM_SEEDS");
            let end: u64 = end.parse().expect("invalid end of KRONIK_SIM_SEEDS");
            assert!(start < end, "KRONIK_SIM_SEEDS must not be empty");
            start..=end - 1
        }
        (Some(_), Some(_)) => panic!("set only one of KRONIK_SIM_SEED and KRONIK_SIM_SEEDS"),
    }
}

fn seeds(defaults: u64) -> RangeInclusive<u64> {
    let var = |key| std::env::var_os(key).map(|s| s.into_string().expect("non-Unicode seed"));
    selection(
        var("KRONIK_SIM_SEED").as_deref(),
        var("KRONIK_SIM_SEEDS").as_deref(),
        defaults,
    )
}

pub fn run<const N: usize>(
    defaults: u64,
    coverage: [&str; N],
    simulate: impl Fn(u64) -> ([bool; N], String),
) {
    let seeds = seeds(defaults);
    let first = *seeds.start();
    let check_coverage = seeds.end() - first >= defaults - 1;
    let mut seen = [false; N];
    for seed in seeds {
        let result = simulate(seed);
        if seed == first {
            assert_eq!(result, simulate(seed), "seed {seed}: nondeterministic run");
        }
        for (seen, hit) in seen.iter_mut().zip(result.0) {
            *seen |= hit;
        }
    }
    if check_coverage {
        for (hit, name) in seen.into_iter().zip(coverage) {
            assert!(hit, "seed range did not exercise {name}");
        }
    }
}

#[test]
fn range_is_half_open_and_single_seed_can_be_u64_max() {
    assert_eq!(selection(None, Some("12..14"), 8), 12..=13);
    assert_eq!(selection(None, None, 8), 0..=7);
    assert_eq!(
        selection(Some(&u64::MAX.to_string()), None, 8),
        u64::MAX..=u64::MAX
    );
}
