//! Reference vectors from IBM's `sev-snp-measure` (Apache-2.0), commit `8f2b337`, for the edk2
//! `AmdSevX64` firmware in its test fixtures (`tests/fixtures/ovmf_AmdSev_suffix.bin`), launched
//! with no kernel command line and SEV features `0x1`.

use attestation_core::{snp_coordinator, snp_launch_digest};

const AP_RESET_EIP: u32 = 0x0080_b004;

const EPYC_V4_1_VCPU: &str = "ddc5224521617a536ee7ce9dd6224d1b58a8d4fda1c741f3\
                              ac99fc4bfa04ba6e9fc98646d4a07a9079397fa3852819b5";
const EPYC_V4_4_VCPUS_PUBLISHED: &str = "5061fffb019493a903613d56d54b94912a1a2f9e4502385f\
                                         5c194616753720a92441310ba6c4933de877c36e23046ad5";

const GENOA_1_VCPU: &str = "e2837fa77a942fbab2f8d16b18715a829bb7f166ba4dd385\
                            7a92d8d4e2a15a3930940f9cc98785a07b085676a13316f3";
const GENOA_2_VCPUS: &str = "4b54a0523466bc50f6718b5e3efb79cbadff9801ec20e89c\
                             e9639e56fffa6357113619a39eb18c2095ed83568083a03f";
const GENOA_4_VCPUS: &str = "4c5a5b6ab245db8083ad5d1465714018fa0b5f683de1d893\
                             5692aafcdb13739a80bde6f7ad9fb4a18eef6baf42377217";
const GENOA_220_VCPUS: &str = "3600b57bab99f82457d5320a3d8df6642e9640192058f2c7\
                               5f9237f2e119018d20157e8d214a032bfdc6a48a8182d10d";
const GENOA_221_VCPUS: &str = "ac6abfe6c3e0576a4ed6dbd92d39480e8ca9625cbfe6af6b\
                               9fae66050e0ebbdf5d63816e63b6d2362e6584545387966b";

fn digest(hex_text: &str) -> [u8; 48] {
    hex::decode(hex_text).unwrap().try_into().unwrap()
}

#[test]
fn three_more_vmsa_pages_reach_the_published_four_vcpu_digest() {
    let naples = snp_launch_digest::cpuid_signature(23, 1, 2);
    assert_eq!(naples, 0x0080_0f12);
    let page = snp_launch_digest::vmsa_page(AP_RESET_EIP, 0x1, naples);
    let mut running = digest(EPYC_V4_1_VCPU);
    for _ in 0..3 {
        snp_launch_digest::extend_with_vmsa(&mut running, &page);
    }
    assert_eq!(hex::encode(running), EPYC_V4_4_VCPUS_PUBLISHED);
}

#[test]
fn manifest_reset_address_text_is_read_most_significant_byte_first() {
    for expanded in [GENOA_2_VCPUS, GENOA_4_VCPUS, GENOA_220_VCPUS] {
        assert!(
            snp_coordinator::measurement_matches_entry(
                &digest(expanded),
                GENOA_1_VCPU,
                "0080b004",
                "Genoa"
            ),
            "{expanded}"
        );
    }
}

#[test]
fn measurement_expansion_stops_at_the_vcpu_bound_and_needs_the_right_inputs() {
    let four = digest(GENOA_4_VCPUS);
    assert!(!snp_coordinator::measurement_matches_entry(
        &digest(GENOA_221_VCPUS),
        GENOA_1_VCPU,
        "0080b004",
        "Genoa"
    ));
    assert!(!snp_coordinator::measurement_matches_entry(
        &four,
        GENOA_1_VCPU,
        "04b08000",
        "Genoa"
    ));
    assert!(!snp_coordinator::measurement_matches_entry(
        &four,
        GENOA_1_VCPU,
        "0080b004",
        "Milan"
    ));
    assert!(!snp_coordinator::measurement_matches_entry(
        &four,
        EPYC_V4_1_VCPU,
        "0080b004",
        "Genoa"
    ));
    assert!(!snp_coordinator::measurement_matches_entry(
        &four,
        GENOA_1_VCPU,
        "0080b0",
        "Genoa"
    ));
    assert!(!snp_coordinator::measurement_matches_entry(
        &four,
        GENOA_1_VCPU,
        "",
        "Genoa"
    ));
}
