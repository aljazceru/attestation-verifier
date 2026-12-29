//! TDX tests. `fixtures/tdx/sdk-dcap-qvl/` holds upstream dcap-qvl quote and collateral samples;
//! `fixtures/tdx/monitor/` holds the monitor's recorded quotes, which have no collateral.

use attestation_core::tdx::{self, Error, Finding, TcbFacts, TdReportFacts, TdxPolicy};
use dcap_qvl::{tcb_info::TcbStatus, QuoteCollateralV3};
use serde_json::Value;
use sha2::{Digest, Sha256};

const SDK_QUOTE: &[u8] = include_bytes!("fixtures/tdx/sdk-dcap-qvl/tdx_quote.bin");
const SDK_COLLATERAL: &[u8] = include_bytes!("fixtures/tdx/sdk-dcap-qvl/tdx_quote_collateral.json");
const SDK_TD15EX_QUOTE: &[u8] = include_bytes!("fixtures/tdx/sdk-dcap-qvl/tdx_quote_td15ex.bin");
const SDK_TD15EX_COLLATERAL: &[u8] =
    include_bytes!("fixtures/tdx/sdk-dcap-qvl/tdx_quote_td15ex_collateral.json");
// 2025-06-20T00:00:00Z, and one second before the TD15EX collateral's earliest nextUpdate.
const NOW_SECS: u64 = 1_750_377_600;
const TD15EX_NOW_SECS: u64 = 1_794_008_710;
const TD15EX_MR_TD: &str =
    "2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70";

const PREM_QUOTE: &[u8] = include_bytes!("fixtures/tdx/monitor/prem-tdx-quote.bin");
const CONFIDENTIALAI_QUOTE: &[u8] =
    include_bytes!("fixtures/tdx/monitor/confidentialai-attest-lb-2026-11-03-quote.bin");
const MONITOR_QUOTES: [(&str, &[u8]); 6] = [
    ("prem-tdx-quote.bin", PREM_QUOTE),
    (
        "nanogpt-own-nonce-intel-quote-0.bin",
        include_bytes!("fixtures/tdx/monitor/nanogpt-own-nonce-intel-quote-0.bin"),
    ),
    (
        "nanogpt-chutes-binding-sample-intel-quote.bin",
        include_bytes!("fixtures/tdx/monitor/nanogpt-chutes-binding-sample-intel-quote.bin"),
    ),
    (
        "confidentialai-attest-lb-2026-11-03-quote.bin",
        CONFIDENTIALAI_QUOTE,
    ),
    (
        "venice-aci1-run3131-intel-quote.bin",
        include_bytes!("fixtures/tdx/monitor/venice-aci1-run3131-intel-quote.bin"),
    ),
    (
        "venice-p-glm53-aci-draft-intel-quote.bin",
        include_bytes!("fixtures/tdx/monitor/venice-p-glm53-aci-draft-intel-quote.bin"),
    ),
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn collateral(json: &[u8]) -> QuoteCollateralV3 {
    serde_json::from_slice(json).unwrap()
}

fn sdk_policy() -> TdxPolicy {
    TdxPolicy {
        minimum_tee_tcb_svn: [0; 16],
        accepted_mr_seams: Vec::new(),
        tdattributes_required: [0; 8],
        tdattributes_allowed: [0, 0, 0, 0x10, 0, 0, 0, 0],
        xfam_allowed: [0xE7, 0x02, 0x06, 0, 0, 0, 0, 0],
    }
}

fn monitor_policy() -> TdxPolicy {
    let mut minimum_tee_tcb_svn = [0; 16];
    minimum_tee_tcb_svn[..3].copy_from_slice(&[3, 1, 2]);
    TdxPolicy {
        minimum_tee_tcb_svn,
        accepted_mr_seams: Vec::new(),
        tdattributes_allowed: [0, 0, 0, 0x10, 0, 0, 0, 0],
        tdattributes_required: [0, 0, 0, 0x10, 0, 0, 0, 0],
        xfam_allowed: [231, 2, 6, 0, 0, 0, 0, 0],
    }
}

fn up_to_date() -> TcbFacts {
    TcbFacts {
        status: "UpToDate".into(),
        advisory_ids: Vec::new(),
        platform_status: TcbStatus::UpToDate,
        qe_status: TcbStatus::UpToDate,
    }
}

#[test]
fn sdk_quote_and_collateral_pairs_authenticate_at_the_sdk_test_times() {
    let v4 = tdx::authenticate(SDK_QUOTE, &collateral(SDK_COLLATERAL), NOW_SECS).unwrap();
    assert_eq!(v4.tcb, up_to_date());
    assert_eq!(tdx::appraise(&v4, &sdk_policy()), []);
    assert_eq!(tdx::appraise(&v4, &monitor_policy()), []);
    assert_eq!(hex(&v4.report.mr_config_id).len(), 96);

    let td15ex = tdx::authenticate(
        SDK_TD15EX_QUOTE,
        &collateral(SDK_TD15EX_COLLATERAL),
        TD15EX_NOW_SECS,
    )
    .unwrap();
    assert_eq!(td15ex.tcb, up_to_date());
    assert_eq!(tdx::appraise(&td15ex, &sdk_policy()), []);
    assert_eq!(tdx::appraise(&td15ex, &monitor_policy()), []);
    assert_eq!(hex(&td15ex.report.mr_td), TD15EX_MR_TD);

    let json = serde_json::to_string(&td15ex).unwrap();
    assert_eq!(
        serde_json::from_str::<tdx::TdxFacts>(&json).unwrap(),
        td15ex
    );
}

#[test]
fn tampered_truncated_and_stale_are_errors_never_findings() {
    let v4_collateral = collateral(SDK_COLLATERAL);
    let not_genuine = |quote: &[u8], now: u64| {
        let err = tdx::authenticate(quote, &v4_collateral, now).unwrap_err();
        assert!(matches!(err, Error::NotGenuine(_)), "{err}");
        err.to_string()
    };
    let mut quote = SDK_QUOTE.to_vec();
    quote[48 + 520] ^= 0x01;
    assert!(not_genuine(&quote, NOW_SECS).starts_with("TDX DCAP quote verification failed"));
    let mut td15ex = SDK_TD15EX_QUOTE.to_vec();
    td15ex[48 + 6 + 649] ^= 0x01;
    assert!(
        tdx::authenticate(&td15ex, &collateral(SDK_TD15EX_COLLATERAL), TD15EX_NOW_SECS)
            .unwrap_err()
            .to_string()
            .starts_with("TDX DCAP quote verification failed")
    );
    assert!(not_genuine(SDK_QUOTE, 1_767_225_600).starts_with("TDX DCAP quote verification"));
    assert!(not_genuine(&[], NOW_SECS).starts_with("TDX DCAP quote verification"));
    assert!(matches!(
        tdx::parse(&SDK_QUOTE[..100]),
        Err(Error::Malformed(_))
    ));
    let mut quote = SDK_TD15EX_QUOTE.to_vec();
    quote[50] ^= 0x01;
    assert!(matches!(tdx::parse(&quote), Err(Error::Malformed(_))));
}

#[test]
fn every_monitor_quote_parses_to_what_the_monitor_tests_assert() {
    let parsed: Vec<(&str, TdReportFacts)> = MONITOR_QUOTES
        .iter()
        .map(|(name, bytes)| (*name, tdx::parse(bytes).unwrap()))
        .collect();
    let get = |name: &str| parsed.iter().find(|(n, _)| *n == name).unwrap().1.clone();

    let prem = get("prem-tdx-quote.bin");
    assert_eq!(
        hex(&prem.report_data),
        "250f6bbd4fb0359bfcc80b3096d3ae829ee62409d2d782d73cc86f18ec0cb1020bd64b9286fa21759e5d6ecfdcd371fe037b43af6e40dcc5d891e66b1cf510fc"
    );

    let bindings: Value =
        serde_json::from_str(include_str!("fixtures/tdx/monitor/nanogpt-bindings.json")).unwrap();
    for name in [
        "nanogpt-own-nonce-intel-quote-0.bin",
        "nanogpt-chutes-binding-sample-intel-quote.bin",
    ] {
        let binding = &bindings[name];
        let expected = hex(&Sha256::digest(
            format!(
                "{}{}",
                binding["nonce"].as_str().unwrap(),
                binding["e2e_pubkey"].as_str().unwrap()
            )
            .as_bytes(),
        ));
        assert_eq!(hex(&get(name).report_data[..32]), expected, "{name}");
    }

    assert_eq!(
        get("confidentialai-attest-lb-2026-11-03-quote.bin").report_data,
        CONFIDENTIALAI_QUOTE[568..632]
    );

    let recorded: Value = serde_json::from_str(include_str!(
        "fixtures/tdx/monitor/venice-server-verification.json"
    ))
    .unwrap();
    for name in [
        "venice-aci1-run3131-intel-quote.bin",
        "venice-p-glm53-aci-draft-intel-quote.bin",
    ] {
        let facts = get(name);
        for (field, actual) in [
            ("mrtd", facts.mr_td.as_slice()),
            ("mrconfigid", facts.mr_config_id.as_slice()),
            ("mrowner", facts.mr_owner.as_slice()),
            ("mrownerconfig", facts.mr_owner_config.as_slice()),
            ("rtmr0", facts.rtmr0.as_slice()),
            ("rtmr1", facts.rtmr1.as_slice()),
            ("rtmr2", facts.rtmr2.as_slice()),
            ("rtmr3", facts.rtmr3.as_slice()),
            ("tdAttributes", facts.td_attributes.as_slice()),
            ("xfam", facts.xfam.as_slice()),
        ] {
            assert_eq!(
                hex(actual),
                recorded[name][field].as_str().unwrap(),
                "{name} {field}"
            );
        }
        assert_eq!(
            hex(&facts.report_data),
            recorded[name]["quote_report_data"].as_str().unwrap()
        );
        assert_eq!(
            hex(&facts.report_data[32..]),
            recorded[name]["nonce"].as_str().unwrap()
        );
    }

    for (name, _) in MONITOR_QUOTES {
        let facts = get(name);
        assert_eq!(
            tdx::appraise_report(&facts, &monitor_policy()),
            [],
            "{name}"
        );
        assert_eq!(tdx::appraise_report(&facts, &sdk_policy()), [], "{name}");
    }
}

#[test]
fn monitor_policy_findings_match_the_monitor_policy_tests() {
    let prem = tdx::parse(PREM_QUOTE).unwrap();
    let default = monitor_policy();
    assert_eq!(tdx::appraise_report(&prem, &default), []);
    let zeroed = TdReportFacts {
        td_attributes: [0; 8],
        xfam: [0; 8],
        ..prem.clone()
    };
    assert_eq!(
        tdx::appraise_report(&zeroed, &default),
        [Finding::TdAttributeRequiredMissing { bit: 28 }]
    );
    let mut stricter = default.clone();
    stricter.tdattributes_required[7] |= 0x80;
    assert_eq!(
        tdx::appraise_report(&prem, &stricter),
        [Finding::TdAttributeRequiredMissing { bit: 63 }]
    );
    let mut xfam = prem.clone();
    xfam.xfam[7] |= 0x80;
    assert_eq!(
        tdx::appraise_report(&xfam, &default),
        [Finding::XfamDisallowed { bit: 63 }]
    );
    let mut permissive = default.clone();
    permissive.xfam_allowed[7] |= 0x80;
    assert_eq!(tdx::appraise_report(&xfam, &permissive), []);
    let mut debug = prem.clone();
    debug.td_attributes[0] |= 1;
    permissive.tdattributes_allowed[0] |= 1;
    assert_eq!(
        tdx::appraise_report(&debug, &permissive),
        [Finding::TdAttributeDebugSet]
    );
    assert_eq!(
        tdx::appraise_report(&debug, &default),
        [Finding::TdAttributeDebugSet]
    );

    let mut any = TdReportFacts {
        tee_tcb_svn: default.minimum_tee_tcb_svn,
        mr_seam: [0x42; 48],
        td_attributes: default.tdattributes_allowed,
        xfam: [0; 8],
        ..prem.clone()
    };
    assert_eq!(tdx::appraise_report(&any, &default), []);

    let below = [Finding::TcbSvnBelowMinimum {
        tee_tcb_svn: prem.tee_tcb_svn,
    }];
    stricter = default.clone();
    stricter.minimum_tee_tcb_svn = [0xff; 16];
    assert_eq!(tdx::appraise_report(&prem, &stricter), below);
    stricter = default.clone();
    stricter.minimum_tee_tcb_svn[0] = prem.tee_tcb_svn[0] + 1;
    assert_eq!(tdx::appraise_report(&prem, &stricter), below);
    stricter = default.clone();
    stricter.tdattributes_allowed = [0; 8];
    assert_eq!(
        tdx::appraise_report(&prem, &stricter),
        [Finding::TdAttributeDisallowed { bit: 28 }]
    );
    stricter = default.clone();
    stricter.xfam_allowed = [0; 8];
    let findings = tdx::appraise_report(&prem, &stricter);
    assert!(
        !findings.is_empty()
            && findings
                .iter()
                .all(|f| matches!(f, Finding::XfamDisallowed { .. }))
    );

    stricter = default.clone();
    stricter.accepted_mr_seams = vec![hex(&prem.mr_seam)];
    assert_eq!(tdx::appraise_report(&prem, &stricter), []);
    assert_eq!(
        tdx::appraise_report(&any, &stricter),
        [Finding::MrSeamNotAllowlisted {
            mr_seam: [0x42; 48]
        }]
    );
    any.tee_tcb_svn = [0; 16];
    any.td_attributes = [0xff; 8];
    let findings = tdx::appraise_report(&any, &stricter);
    assert_eq!(
        findings[0],
        Finding::TcbSvnBelowMinimum {
            tee_tcb_svn: [0; 16]
        }
    );
    assert_eq!(
        findings[1],
        Finding::MrSeamNotAllowlisted {
            mr_seam: [0x42; 48]
        }
    );
    assert_eq!(findings[2], Finding::TdAttributeDebugSet);
}

#[test]
fn tcb_findings_carry_status_advisories_and_component_status() {
    let tcb = |status: &str, advisory_ids: &[&str], platform: TcbStatus, qe: TcbStatus| TcbFacts {
        status: status.into(),
        advisory_ids: advisory_ids.iter().map(|id| id.to_string()).collect(),
        platform_status: platform,
        qe_status: qe,
    };
    let both_up_to_date = (TcbStatus::UpToDate, TcbStatus::UpToDate);
    let advisory = || Finding::Advisories {
        advisory_ids: vec!["INTEL-SA-00000".into()],
    };
    for status in [
        "OutOfDate",
        "OutOfDateConfigurationNeeded",
        "SWHardeningNeeded",
        "ConfigurationNeeded",
        "Revoked",
    ] {
        assert_eq!(
            tdx::appraise_tcb(&tcb(
                status,
                &["INTEL-SA-00000"],
                both_up_to_date.0,
                both_up_to_date.1
            )),
            [
                Finding::TcbNotUpToDate {
                    status: status.into()
                },
                advisory()
            ]
        );
    }
    assert_eq!(
        tdx::appraise_tcb(&tcb(
            "UpToDate",
            &["INTEL-SA-00000"],
            both_up_to_date.0,
            both_up_to_date.1
        )),
        [advisory()]
    );
    assert_eq!(
        tdx::appraise_tcb(&tcb(
            "UpToDate",
            &[],
            TcbStatus::SWHardeningNeeded,
            TcbStatus::ConfigurationNeeded
        )),
        [Finding::TcbComponentNotUpToDate {
            platform: TcbStatus::SWHardeningNeeded,
            qe: TcbStatus::ConfigurationNeeded,
        }]
    );
    assert_eq!(tdx::appraise_tcb(&up_to_date()), []);
}

#[test]
fn every_finding_has_a_stable_kebab_case_code_and_a_display() {
    let findings = [
        Finding::TcbNotUpToDate {
            status: "OutOfDate".into(),
        },
        Finding::Advisories {
            advisory_ids: vec![],
        },
        Finding::TcbComponentNotUpToDate {
            platform: TcbStatus::UpToDate,
            qe: TcbStatus::Revoked,
        },
        Finding::TcbSvnBelowMinimum {
            tee_tcb_svn: [0; 16],
        },
        Finding::MrSeamNotAllowlisted { mr_seam: [0; 48] },
        Finding::TdAttributeDebugSet,
        Finding::TdAttributeRequiredMissing { bit: 28 },
        Finding::TdAttributeDisallowed { bit: 30 },
        Finding::XfamDisallowed { bit: 3 },
    ];
    let codes: Vec<&str> = findings.iter().map(Finding::code).collect();
    for finding in &findings {
        assert!(finding.code().starts_with("tdx-") && !finding.code().contains('_'));
        assert!(!finding.to_string().is_empty());
    }
    let mut unique = codes.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), codes.len());
}
