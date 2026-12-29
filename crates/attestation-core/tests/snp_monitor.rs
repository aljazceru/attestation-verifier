//! SEV-SNP monitor-parity tests against `attestation_core::snp`.

use attestation_core::snp;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, RsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING, RSA_PSS_SHA384};
use x509_cert::der::Decode;

fn der_len(length: usize) -> Vec<u8> {
    if length < 0x80 {
        return vec![length as u8];
    }
    let bytes = length.to_be_bytes();
    let first = bytes.iter().position(|byte| *byte != 0).unwrap();
    let significant = &bytes[first..];
    let mut out = vec![0x80 | significant.len() as u8];
    out.extend_from_slice(significant);
    out
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    der_tlv(0x30, &content)
}

fn der_oid(content: &[u8]) -> Vec<u8> {
    der_tlv(0x06, content)
}

fn rsassa_pss_sha384_algorithm() -> Vec<u8> {
    let sha384 = der_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]);
    let null = der_tlv(0x05, &[]);
    let hash_algorithm = der_sequence(&[&sha384, &null]);
    let hash_wrapper = der_tlv(0xa0, &hash_algorithm);
    let mgf1 = der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08]);
    let mgf_hash = der_sequence(&[&sha384, &null]);
    let mgf = der_sequence(&[&mgf1, &mgf_hash]);
    let mgf_wrapper = der_tlv(0xa1, &mgf);
    let salt_length = der_tlv(0x02, &[0x30]);
    let salt_wrapper = der_tlv(0xa2, &salt_length);
    let params = der_sequence(&[&hash_wrapper, &mgf_wrapper, &salt_wrapper]);
    let pss = der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]);
    der_sequence(&[&pss, &params])
}

fn read_tlv(der: &[u8], pos: usize) -> (u8, usize, usize) {
    let tag = der[pos];
    let mut cursor = pos + 1;
    let first = der[cursor];
    cursor += 1;
    let length = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        let mut length = 0usize;
        for byte in &der[cursor..cursor + count] {
            length = length * 256 + *byte as usize;
        }
        cursor += count;
        length
    };
    (tag, cursor, cursor + length)
}

fn split_signed_der(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (tag, content_start, content_end) = read_tlv(der, 0);
    assert_eq!(tag, 0x30, "signed object must be a DER sequence");
    assert_eq!(
        content_end,
        der.len(),
        "signed object must not have trailing bytes"
    );
    let mut fields = Vec::new();
    let mut pos = content_start;
    for _ in 0..3 {
        let (_, _, end) = read_tlv(der, pos);
        fields.push(der[pos..end].to_vec());
        pos = end;
    }
    assert_eq!(
        pos, content_end,
        "signed object must have exactly three fields"
    );
    (fields.remove(0), fields.remove(1))
}

fn resign_as_rsa_pss_sha384(signed_der: &[u8], key: &RsaKeyPair) -> Vec<u8> {
    let (tbs, _signature_bit_string) = split_signed_der(signed_der);
    let rng = SystemRandom::new();
    let mut signature = vec![0u8; key.public().modulus_len()];
    key.sign(&RSA_PSS_SHA384, &rng, &tbs, &mut signature)
        .expect("test RSA key must sign");
    let mut bit_string_content = vec![0u8];
    bit_string_content.extend_from_slice(&signature);
    let bit_string = der_tlv(0x03, &bit_string_content);
    let algorithm = rsassa_pss_sha384_algorithm();
    der_sequence(&[&tbs, &algorithm, &bit_string])
}

struct TestRsaKey {
    rcgen: rcgen::KeyPair,
    ring: RsaKeyPair,
}

fn test_rsa_key() -> TestRsaKey {
    let rcgen = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA384, rcgen::RsaKeySize::_2048)
        .expect("aws-lc must generate an RSA test key");
    let ring = RsaKeyPair::from_pkcs8(&rcgen.serialize_der())
        .or_else(|_| RsaKeyPair::from_der(&rcgen.serialize_der()))
        .expect("generated RSA test key must parse");
    TestRsaKey { rcgen, ring }
}

fn test_dn(cn: &str) -> rcgen::DistinguishedName {
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, cn);
    dn
}

fn ca_params(cn: &str, serial: u64) -> rcgen::CertificateParams {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = test_dn(cn);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2050, 1, 1);
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial as u8]));
    params
}

fn leaf_params(cn: &str, serial: u64, hwid: &[u8; 64], spl: [u8; 4]) -> rcgen::CertificateParams {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = test_dn(cn);
    params.is_ca = rcgen::IsCa::NoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2050, 1, 1);
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial as u8]));
    let mut hwid_ext = vec![0x04, 0x40];
    hwid_ext.extend_from_slice(hwid);
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 3704, 1, 4],
            hwid_ext,
        ));
    for (suffix, value) in [(1u64, spl[0]), (2, spl[1]), (3, spl[2]), (8, spl[3])] {
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 3704, 1, 3, suffix],
                vec![0x02, 0x01, value],
            ));
    }
    params
}

struct SyntheticChain {
    ark: rcgen::Certificate,
    ark_key: TestRsaKey,
    ark_der: Vec<u8>,
    ask_der: Vec<u8>,
    vcek_der: Vec<u8>,
    report_key: EcdsaKeyPair,
}

fn synthetic_chain(spl: [u8; 4], chip_id: &[u8; 64]) -> SyntheticChain {
    let ark_key = test_rsa_key();
    let ask_key = test_rsa_key();
    let ark = ca_params("AMD ARK test", 1)
        .self_signed(&ark_key.rcgen)
        .unwrap();
    let ark_der = resign_as_rsa_pss_sha384(ark.der().as_ref(), &ark_key.ring);
    // The re-signed DER keeps the TBS of `ark`, so `ark` is still the right rcgen issuer.
    let ask = ca_params("AMD ASK test", 2)
        .signed_by(
            &ask_key.rcgen,
            &rcgen::Issuer::from_ca_cert_der(ark.der(), &ark_key.rcgen).unwrap(),
        )
        .unwrap();
    let ask_der = resign_as_rsa_pss_sha384(ask.der().as_ref(), &ark_key.ring);

    let rng = SystemRandom::new();
    let vcek_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let report_key = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P384_SHA384_FIXED_SIGNING,
        &vcek_key.serialize_der(),
        &rng,
    )
    .expect("P-384 test key must parse");
    let vcek = leaf_params("AMD VCEK test", 3, chip_id, spl)
        .signed_by(
            &vcek_key,
            &rcgen::Issuer::from_ca_cert_der(ask.der(), &ask_key.rcgen).unwrap(),
        )
        .unwrap();
    let vcek_der = resign_as_rsa_pss_sha384(vcek.der().as_ref(), &ask_key.ring);

    SyntheticChain {
        ark,
        ark_key,
        ark_der,
        ask_der,
        vcek_der,
        report_key,
    }
}

fn synthetic_crl(
    issuer: &rcgen::Certificate,
    issuer_key: &TestRsaKey,
    revoked: &[u8],
    this_update: (i32, u8, u8),
    next_update: (i32, u8, u8),
) -> Vec<u8> {
    let this_update = rcgen::date_time_ymd(this_update.0, this_update.1, this_update.2);
    let next_update = rcgen::date_time_ymd(next_update.0, next_update.1, next_update.2);
    let revoked_certs = revoked
        .iter()
        .map(|serial| rcgen::RevokedCertParams {
            serial_number: rcgen::SerialNumber::from_slice(&[*serial]),
            revocation_time: this_update,
            reason_code: None,
            invalidity_date: None,
        })
        .collect();
    let crl = rcgen::CertificateRevocationListParams {
        this_update,
        next_update,
        crl_number: rcgen::SerialNumber::from_slice(&[1u8]),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(&rcgen::Issuer::from_ca_cert_der(issuer.der(), &issuer_key.rcgen).unwrap())
    .unwrap();
    resign_as_rsa_pss_sha384(crl.der().as_ref(), &issuer_key.ring)
}

const CRL_NOW_MS: u64 = 1_785_000_000_000;

fn check_crl(chain: &SyntheticChain, crl_der: &[u8]) -> snp::Result<(u64, u64)> {
    check_crl_at(chain, crl_der, CRL_NOW_MS)
}

fn check_crl_at(
    chain: &SyntheticChain,
    crl_der: &[u8],
    now_epoch_ms: u64,
) -> snp::Result<(u64, u64)> {
    let crl = x509_cert::crl::CertificateList::from_der(crl_der).map_err(|err| {
        attestation_core::Error::InvalidCertificate(format!("AMD KDS CRL is not a DER CRL: {err}"))
    })?;
    let ark = x509_cert::Certificate::from_der(&chain.ark_der).unwrap();
    let ask = x509_cert::Certificate::from_der(&chain.ask_der).unwrap();
    let serials = [
        ark.tbs_certificate().serial_number().as_bytes().to_vec(),
        ask.tbs_certificate().serial_number().as_bytes().to_vec(),
    ];
    let serial_refs: Vec<&[u8]> = serials.iter().map(Vec::as_slice).collect();
    snp::verify_amd_crl(&crl, &ark, &serial_refs, now_epoch_ms)
}

fn write_tcb(report: &mut [u8], start: usize, tcb: [u8; 4]) {
    report[start] = tcb[0];
    report[start + 1] = tcb[1];
    report[start + 6] = tcb[2];
    report[start + 7] = tcb[3];
}

fn signed_test_report(
    chain: &SyntheticChain,
    chip_id: &[u8; 64],
    reported_tcb: [u8; 4],
    current_tcb: [u8; 4],
) -> Vec<u8> {
    let mut report = vec![0u8; snp::REPORT_BYTES];
    report[..4].copy_from_slice(&2u32.to_le_bytes());
    report[52..56].copy_from_slice(&1u32.to_le_bytes());
    report[snp::CHIP_ID].copy_from_slice(chip_id);
    write_tcb(&mut report, snp::REPORTED_TCB.start, reported_tcb);
    write_tcb(&mut report, snp::CURRENT_TCB.start, current_tcb);
    write_tcb(&mut report, snp::COMMITTED_TCB.start, current_tcb);
    write_tcb(&mut report, snp::LAUNCH_TCB.start, current_tcb);

    let rng = SystemRandom::new();
    let signature = chain
        .report_key
        .sign(&rng, &report[..672])
        .expect("report signing must work");
    assert_eq!(signature.as_ref().len(), 96);
    let mut r = signature.as_ref()[..48].to_vec();
    let mut s = signature.as_ref()[48..].to_vec();
    r.reverse();
    s.reverse();
    report[672..720].copy_from_slice(&r);
    report[744..792].copy_from_slice(&s);
    report
}

fn authenticate(chain: &SyntheticChain, report: &[u8]) -> snp::Result<snp::SnpFacts> {
    let evidence = snp::parse(report).unwrap();
    snp::authenticate_with_chain(
        &evidence,
        &snp::ChainAuthenticateInput {
            ark_der: &chain.ark_der,
            ask_der: &chain.ask_der,
            vcek_der: &chain.vcek_der,
            generation: snp::SnpGeneration::Genoa,
            expected_report_data_sha256: None,
            now_epoch_ms: 1_785_000_000_000,
        },
    )
}

#[test]
fn snp_rejects_certificate_tcb_higher_in_one_component_and_lower_in_another() {
    let chip_id = [0xabu8; 64];
    let chain = synthetic_chain([3, 2, 25, 4], &chip_id);
    let report = signed_test_report(&chain, &chip_id, [3, 2, 25, 4], [4, 2, 20, 4]);
    let err = authenticate(&chain, &report)
        .expect_err("a certificate TCB higher in one component must be rejected");
    assert!(
        err.to_string()
            .contains("VCEK cert TCB exceeds current TCB"),
        "{err}"
    );
}

#[test]
fn crl_empty_valid_list_passes() {
    let chain = synthetic_chain([1, 2, 3, 4], &[0xab; 64]);
    let crl = synthetic_crl(&chain.ark, &chain.ark_key, &[], (2020, 1, 1), (2099, 1, 1));
    check_crl(&chain, &crl).expect("fresh empty CRL must pass");
}

#[test]
fn crl_revoked_chain_cert_is_rejected() {
    let chain = synthetic_chain([1, 2, 3, 4], &[0xab; 64]);
    let crl = synthetic_crl(&chain.ark, &chain.ark_key, &[2], (2020, 1, 1), (2099, 1, 1));
    let err = check_crl(&chain, &crl).expect_err("revoked ASK must be rejected");
    assert!(
        matches!(err, attestation_core::Error::CertificateRevoked(_)),
        "{err}"
    );
    assert!(err.to_string().contains("revokes a certificate"), "{err}");
}

#[test]
fn crl_stale_next_update_is_collateral_not_trust_failure() {
    let chain = synthetic_chain([1, 2, 3, 4], &[0xab; 64]);
    let crl = synthetic_crl(&chain.ark, &chain.ark_key, &[], (2019, 1, 1), (2021, 1, 1));
    let err =
        check_crl_at(&chain, &crl, 1_641_000_000_000).expect_err("stale CRL must be rejected");
    assert!(
        matches!(err, attestation_core::Error::InvalidCertificate(_)),
        "{err}"
    );
    assert_eq!(
        err.to_string(),
        "AMD KDS CRL is outside its validity period"
    );
}

#[test]
fn crl_signed_by_wrong_key_is_rejected() {
    let chain = synthetic_chain([1, 2, 3, 4], &[0xab; 64]);
    let wrong_key = test_rsa_key();
    let impostor = ca_params("AMD ARK test", 8)
        .self_signed(&wrong_key.rcgen)
        .unwrap();
    let crl = synthetic_crl(&impostor, &wrong_key, &[], (2020, 1, 1), (2099, 1, 1));
    let err = check_crl(&chain, &crl).expect_err("CRL signed by the wrong key must be rejected");
    assert!(
        matches!(err, attestation_core::Error::InvalidCertificate(_)),
        "{err}"
    );
    assert!(
        err.to_string().contains("AMD KDS CRL signature is invalid"),
        "{err}"
    );
}

#[test]
fn crl_unparseable_blob_is_rejected() {
    let err = snp::verify_genoa_crl_at(b"not a crl", CRL_NOW_MS)
        .expect_err("unparseable CRL must be rejected");
    assert!(
        matches!(err, attestation_core::Error::InvalidCertificate(_)),
        "{err}"
    );
    assert!(
        err.to_string().contains("AMD KDS CRL is not a DER CRL"),
        "{err}"
    );
}

#[test]
fn crl_wrong_issuer_is_rejected() {
    let chain = synthetic_chain([1, 2, 3, 4], &[0xab; 64]);
    let other_key = test_rsa_key();
    let other_ark = ca_params("Different ARK", 7)
        .self_signed(&other_key.rcgen)
        .unwrap();
    let crl = synthetic_crl(&other_ark, &other_key, &[], (2020, 1, 1), (2099, 1, 1));
    let err = check_crl(&chain, &crl).expect_err("wrong CRL issuer must be rejected");
    assert!(
        matches!(err, attestation_core::Error::InvalidCertificate(_)),
        "{err}"
    );
    assert!(
        err.to_string().contains("AMD KDS CRL is not issued by"),
        "{err}"
    );
}

#[test]
fn crl_future_this_update_is_not_current_collateral() {
    let chain = synthetic_chain([1, 2, 3, 4], &[0xab; 64]);
    let crl = synthetic_crl(&chain.ark, &chain.ark_key, &[], (2080, 1, 1), (2099, 1, 1));
    let err = check_crl(&chain, &crl).expect_err("future CRL must be rejected");
    assert!(
        matches!(err, attestation_core::Error::InvalidCertificate(_)),
        "{err}"
    );
    assert_eq!(
        err.to_string(),
        "AMD KDS CRL is outside its validity period"
    );
}

#[test]
fn ark_crl_cannot_revoke_another_issuers_vcek_by_serial_collision() {
    let chain = synthetic_chain([1, 2, 3, 4], &[0xab; 64]);
    let crl = synthetic_crl(&chain.ark, &chain.ark_key, &[3], (2020, 1, 1), (2099, 1, 1));
    check_crl(&chain, &crl).unwrap();
}

fn fixture(path: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{path}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn turin_report() -> Vec<u8> {
    fixture("snp/turin-report.bin")
}

fn genoa_report() -> Vec<u8> {
    fixture("snp/near-tinfoil-router-report.bin")
}

fn appraise(report: &[u8], generation: Option<snp::SnpGeneration>) -> snp::MonitorTcbAppraisal {
    snp::appraise_monitor_tcb_report(report, generation)
}

fn set_snp_microcode(report: &mut [u8], snp_value: u8, microcode: u8) {
    for range in [snp::CURRENT_TCB, snp::REPORTED_TCB] {
        report[range.start + 6] = snp_value;
        report[range.start + 7] = microcode;
    }
}

#[test]
fn turin_report_with_minimum_ucode_is_not_proven_not_failed() {
    let appraisal = appraise(&turin_report(), Some(snp::SnpGeneration::Turin));
    assert_eq!(appraisal.out_of_date, None);
    let reason = appraisal
        .not_proven
        .expect("Turin TCB is not fully provable");
    assert!(reason.contains(
        "no Turin bootloader/TEE/SNP/FMC minimum is enforced (AMD-SB-3034 values withdrawn 2026-09-24"
    ), "{reason}");
    assert!(reason.ends_with("TCB not proven"), "{reason}");
}

#[test]
fn turin_microcode_below_the_published_minimum_is_out_of_date_not_rejected() {
    let mut report = turin_report();
    report[snp::CURRENT_TCB.start + 7] = 0x50;
    report[snp::REPORTED_TCB.start + 7] = 0x50;
    let reason = appraise(&report, Some(snp::SnpGeneration::Turin))
        .out_of_date
        .unwrap();
    assert!(
        reason.contains("Current TCB below minimum: bl=3 tee=2 snp=5 ucode=80"),
        "{reason}"
    );
    assert!(
        reason.contains("Turin C1 microcode minimum 0x51 per AMD-SB-3027"),
        "{reason}"
    );

    let mut report = turin_report();
    report[snp::REPORTED_TCB.start + 7] = 0x50;
    let reason = appraise(&report, Some(snp::SnpGeneration::Turin))
        .out_of_date
        .unwrap();
    assert!(reason.contains("Reported TCB below minimum"), "{reason}");
}

#[test]
fn turin_dense_b0_uses_its_own_published_microcode_minimum() {
    let mut report = turin_report();
    report[snp::CPUID_FAMILY_OFFSET + 1] = 0x10;
    report[snp::CURRENT_TCB.start + 7] = 0x4e;
    report[snp::REPORTED_TCB.start + 7] = 0x4e;
    let appraisal = appraise(&report, Some(snp::SnpGeneration::Turin));
    assert_eq!(appraisal.out_of_date, None);
    assert!(appraisal
        .not_proven
        .unwrap()
        .contains("no Turin bootloader/TEE/SNP/FMC minimum is enforced"));

    report[snp::CURRENT_TCB.start + 7] = 0x4d;
    let reason = appraise(&report, Some(snp::SnpGeneration::Turin))
        .out_of_date
        .unwrap();
    assert!(
        reason.contains("Turin Dense B0 microcode minimum 0x4e per AMD-SB-3027"),
        "{reason}"
    );
}

#[test]
fn turin_unknown_variant_and_unknown_generation_are_not_proven_not_failed() {
    let mut report = turin_report();
    report[snp::CPUID_FAMILY_OFFSET + 1] = 0x04;
    let reason = appraise(&report, Some(snp::SnpGeneration::Turin))
        .not_proven
        .unwrap();
    assert!(
        reason.contains("Turin microcode minimum unknown for family=0x1a model=0x04 stepping=1"),
        "{reason}"
    );

    let mut report = turin_report();
    report[snp::CPUID_FAMILY_OFFSET + 2] = 2;
    let reason = appraise(&report, Some(snp::SnpGeneration::Turin))
        .not_proven
        .unwrap();
    assert!(reason.contains("microcode minimum unknown"), "{reason}");

    let reason = appraise(&turin_report(), None).not_proven.unwrap();
    assert!(
        reason.contains("does not identify its AMD CPU generation"),
        "{reason}"
    );
}

#[test]
fn milan_and_genoa_use_the_amd_published_variant_table() {
    let genoa = genoa_report();
    assert_eq!(
        appraise(&genoa, Some(snp::SnpGeneration::Genoa)),
        snp::MonitorTcbAppraisal::default(),
        "a variant at AMD's published level carries no out-of-date or not-proven reason"
    );

    let mut behind = genoa.clone();
    set_snp_microcode(&mut behind, 0x17, 0x54);
    let reason = appraise(&behind, Some(snp::SnpGeneration::Genoa))
        .out_of_date
        .unwrap();
    assert!(
        reason.starts_with("Genoa B1 platform TCB is below"),
        "{reason}"
    );
    assert!(
        reason.contains("AMD-SB-3027 (Low) requires microcode >= 0x56"),
        "{reason}"
    );
    assert!(
        !reason.contains("AMD-SB-3019"),
        "the EntrySign level is met and must not be named: {reason}"
    );
    assert!(
        reason.contains("current TCB reports snp=0x17 microcode=0x54"),
        "{reason}"
    );

    let mut pre_entrysign = genoa.clone();
    set_snp_microcode(&mut pre_entrysign, 0x15, 0x48);
    let reason = appraise(&pre_entrysign, Some(snp::SnpGeneration::Genoa))
        .out_of_date
        .unwrap();
    assert!(
        reason.contains("AMD-SB-3019 (High) requires snp >= 0x17 and microcode >= 0x54"),
        "{reason}"
    );
    assert!(
        reason.contains("AMD-SB-3027 (Low) requires microcode >= 0x56"),
        "{reason}"
    );
    assert!(
        !reason.contains(';'),
        "one reason must not contain a semicolon: {reason}"
    );

    let mut reported_below = genoa.clone();
    reported_below[snp::REPORTED_TCB.start + 7] = 0x54;
    let reason = appraise(&reported_below, Some(snp::SnpGeneration::Genoa))
        .out_of_date
        .unwrap();
    assert!(reason.contains("reported TCB reports"), "{reason}");

    for (model, stepping, snp_value, microcode, generation) in [
        (0x11u8, 2u8, 0x17u8, 0x51u8, snp::SnpGeneration::Genoa),
        (0xa0, 2, 0x17, 0x1b, snp::SnpGeneration::Genoa),
        (0x01, 2, 0x18, 0x47, snp::SnpGeneration::Milan),
        (0x01, 1, 0x18, 0xde, snp::SnpGeneration::Milan),
    ] {
        let mut variant = genoa.clone();
        variant[snp::CPUID_FAMILY_OFFSET + 1] = model;
        variant[snp::CPUID_FAMILY_OFFSET + 2] = stepping;
        set_snp_microcode(&mut variant, snp_value, microcode);
        assert_eq!(
            appraise(&variant, Some(generation)),
            snp::MonitorTcbAppraisal::default(),
            "model {model:#04x} stepping {stepping} at AMD's published level"
        );
    }

    let mut unknown = genoa.clone();
    unknown[snp::CPUID_FAMILY_OFFSET + 2] = 3;
    let appraisal = appraise(&unknown, Some(snp::SnpGeneration::Genoa));
    assert_eq!(appraisal.out_of_date, None);
    assert!(appraisal.not_proven.unwrap().contains(
        "No AMD-published TCB minimum is configured for CPUID family=0x19 model=0x11 stepping=3"
    ));

    let mut legacy = vec![0u8; snp::REPORT_BYTES];
    legacy[..4].copy_from_slice(&2u32.to_le_bytes());
    for range in [snp::CURRENT_TCB, snp::REPORTED_TCB] {
        legacy[range].copy_from_slice(&(10u64 | (27u64 << 48) | (88u64 << 56)).to_le_bytes());
    }
    let appraisal = appraise(&legacy, Some(snp::SnpGeneration::Genoa));
    assert_eq!(appraisal.out_of_date, None);
    assert!(appraisal
        .not_proven
        .unwrap()
        .contains("family=absent model=absent stepping=absent"));
}
