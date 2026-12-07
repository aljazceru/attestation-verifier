// Ported from the Python sev-snp-measure tool
// (sevsnpmeasure/gctx.py, vmsa.py and vcpu_types.py):
//
//   Copyright 2022- IBM Inc. All rights reserved
//   SPDX-License-Identifier: Apache-2.0
//   https://github.com/virtee/sev-snp-measure
//
// Only what is needed to add application-processor VMSA pages to an existing
// launch digest is ported: the QEMU register state, no SVSM, no OVMF parsing.

//! AMD SEV-SNP launch digest arithmetic: extends a digest by one VMSA page per further vCPU.

use sha2::{Digest, Sha384};

pub const DIGEST_LEN: usize = 48;
pub const PAGE_LEN: usize = 4096;
pub const PAGE_TYPE_VMSA: u8 = 0x02;
/// Guest physical address every VMSA page is recorded at (value from sev-snp-measure).
pub const VMSA_GPA: u64 = 0xFFFF_FFFF_F000;

const PAGE_INFO_LEN: usize = 0x70;

/// Hashes a `PAGE_INFO` structure (SEV-SNP firmware ABI, `SNP_LAUNCH_UPDATE`).
pub fn extend(
    digest: &mut [u8; DIGEST_LEN],
    page_type: u8,
    gpa: u64,
    page_digest: &[u8; DIGEST_LEN],
) {
    let mut page_info = [0u8; PAGE_INFO_LEN];
    page_info[..DIGEST_LEN].copy_from_slice(digest);
    page_info[DIGEST_LEN..2 * DIGEST_LEN].copy_from_slice(page_digest);
    page_info[96..98].copy_from_slice(&(PAGE_INFO_LEN as u16).to_le_bytes());
    page_info[98] = page_type;
    // Bytes 99..104 (IMI flag, VMPL permissions, reserved) stay zero.
    page_info[104..112].copy_from_slice(&gpa.to_le_bytes());
    *digest = Sha384::digest(page_info).into();
}

pub fn extend_with_vmsa(digest: &mut [u8; DIGEST_LEN], vmsa_page: &[u8; PAGE_LEN]) {
    let page_digest: [u8; DIGEST_LEN] = Sha384::digest(vmsa_page).into();
    extend(digest, PAGE_TYPE_VMSA, VMSA_GPA, &page_digest);
}

// Offsets into the VMSA (AMD64 Architecture Programmer's Manual volume 2, table B-4).
const SEG_ES: usize = 0x000;
const SEG_CS: usize = 0x010;
const SEG_SS: usize = 0x020;
const SEG_DS: usize = 0x030;
const SEG_FS: usize = 0x040;
const SEG_GS: usize = 0x050;
const SEG_GDTR: usize = 0x060;
const SEG_LDTR: usize = 0x070;
const SEG_IDTR: usize = 0x080;
const SEG_TR: usize = 0x090;
const EFER: usize = 0x0d0;
const CR4: usize = 0x148;
const CR0: usize = 0x158;
const DR7: usize = 0x160;
const DR6: usize = 0x168;
const RFLAGS: usize = 0x170;
const RIP: usize = 0x178;
const G_PAT: usize = 0x268;
const RDX: usize = 0x310;
const SEV_FEATURES: usize = 0x3b0;
const XCR0: usize = 0x3e8;
const MXCSR: usize = 0x408;
const X87_FCW: usize = 0x410;

fn put_segment(
    page: &mut [u8; PAGE_LEN],
    at: usize,
    selector: u16,
    attributes: u16,
    limit: u32,
    base: u64,
) {
    page[at..at + 2].copy_from_slice(&selector.to_le_bytes());
    page[at + 2..at + 4].copy_from_slice(&attributes.to_le_bytes());
    page[at + 4..at + 8].copy_from_slice(&limit.to_le_bytes());
    page[at + 8..at + 16].copy_from_slice(&base.to_le_bytes());
}

fn put_u64(page: &mut [u8; PAGE_LEN], at: usize, value: u64) {
    page[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// The VMSA page of a vCPU that starts at `eip`, as QEMU with KVM initialises it.
pub fn vmsa_page(eip: u32, sev_features: u64, cpuid_signature: u32) -> [u8; PAGE_LEN] {
    let mut page = [0u8; PAGE_LEN];
    let eip = u64::from(eip);
    put_segment(&mut page, SEG_ES, 0, 0x93, 0xffff, 0);
    put_segment(&mut page, SEG_CS, 0xf000, 0x9b, 0xffff, eip & 0xffff_0000);
    put_segment(&mut page, SEG_SS, 0, 0x93, 0xffff, 0);
    put_segment(&mut page, SEG_DS, 0, 0x93, 0xffff, 0);
    put_segment(&mut page, SEG_FS, 0, 0x93, 0xffff, 0);
    put_segment(&mut page, SEG_GS, 0, 0x93, 0xffff, 0);
    put_segment(&mut page, SEG_GDTR, 0, 0, 0xffff, 0);
    put_segment(&mut page, SEG_LDTR, 0, 0x82, 0xffff, 0);
    put_segment(&mut page, SEG_IDTR, 0, 0, 0xffff, 0);
    put_segment(&mut page, SEG_TR, 0, 0x8b, 0xffff, 0);
    put_u64(&mut page, EFER, 0x1000); // KVM enables EFER_SVME
    put_u64(&mut page, CR4, 0x40); // KVM enables X86_CR4_MCE
    put_u64(&mut page, CR0, 0x10);
    put_u64(&mut page, DR7, 0x400);
    put_u64(&mut page, DR6, 0xffff_0ff0);
    put_u64(&mut page, RFLAGS, 0x2);
    put_u64(&mut page, RIP, eip & 0xffff);
    put_u64(&mut page, G_PAT, 0x0007_0406_0007_0406);
    put_u64(&mut page, RDX, u64::from(cpuid_signature));
    put_u64(&mut page, SEV_FEATURES, sev_features);
    put_u64(&mut page, XCR0, 0x1);
    page[MXCSR..MXCSR + 4].copy_from_slice(&0x1f80u32.to_le_bytes());
    page[X87_FCW..X87_FCW + 2].copy_from_slice(&0x37fu16.to_le_bytes());
    page
}

/// `CPUID Fn0000_0001_EAX` for a family, model and stepping (AMD publication 25481).
pub fn cpuid_signature(family: u32, model: u32, stepping: u32) -> u32 {
    let (family_low, family_high) = if family > 0xf {
        (0xf, (family - 0xf) & 0xff)
    } else {
        (family, 0)
    };
    (family_high << 20)
        | (((model >> 4) & 0xf) << 16)
        | (family_low << 8)
        | ((model & 0xf) << 4)
        | (stepping & 0xf)
}
