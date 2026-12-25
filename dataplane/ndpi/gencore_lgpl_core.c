/*
 * gencore_lgpl_core.c
 *
 * Copyright (C) 2026 - Gencore
 *
 * This file is part of the Gencore build of nDPI (DPI-11, ADR-0137): libndpi built from nDPI's
 * LGPL core only. nDPI 6.x marks its TLS, QUIC, DNS and DHCP dissectors
 * (src/lib/protocols/{tls,quic,dns,dhcp}.c) as dual-licensed with ntop's commercial licence;
 * dataplane/ndpi/prepare.sh removes those four files before the build and adds this one in their
 * place. It defines the symbols that the rest of the library calls in them, so that the LGPL
 * dissectors link and behave as if TLS, QUIC, DNS and DHCP were never detected. Nothing here is
 * taken from the removed files: each definition does nothing, or reports "not found".
 *
 * nDPI is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * nDPI is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with nDPI.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <stdio.h>

#include "ndpi_api.h"
#include "ndpi_private.h"

/* The dissectors are not built, so there is nothing to register. */
void init_tls_dissector(struct ndpi_detection_module_struct *ndpi_struct) {
  (void)ndpi_struct;
}

void init_quic_dissector(struct ndpi_detection_module_struct *ndpi_struct) {
  (void)ndpi_struct;
}

void init_dns_dissector(struct ndpi_detection_module_struct *ndpi_struct) {
  (void)ndpi_struct;
}

void init_dhcp_dissector(struct ndpi_detection_module_struct *ndpi_struct) {
  (void)ndpi_struct;
}

/* LGPL dissectors that hand a flow over to TLS (STARTTLS in SMTP, POP, IMAP and FTP; TLS
   inside STUN, RDP and obfuscated HTTP): the hand-over does nothing, and the flow keeps the
   protocol its own dissector gave it. */
void switch_extra_dissection_to_tls(struct ndpi_detection_module_struct *ndpi_struct,
                                    struct ndpi_flow_struct *flow) {
  (void)ndpi_struct, (void)flow;
}

void switch_extra_dissection_to_tls_obfuscated_heur(struct ndpi_detection_module_struct *ndpi_struct,
                                                    struct ndpi_flow_struct *flow) {
  (void)ndpi_struct, (void)flow;
}

void switch_to_tls(struct ndpi_detection_module_struct *ndpi_struct,
                   struct ndpi_flow_struct *flow, int first_dtls_pkt) {
  (void)ndpi_struct, (void)flow, (void)first_dtls_pkt;
}

int ndpi_search_tls_tcp(struct ndpi_detection_module_struct *ndpi_struct,
                        struct ndpi_flow_struct *flow) {
  (void)ndpi_struct, (void)flow;
  return(0); /* nothing more to dissect */
}

/* No packet is DTLS: STUN and RTP then never hand one to the (absent) TLS code. */
int is_dtls(const u_int8_t *buf, u_int32_t buf_len, u_int32_t *block_len) {
  (void)buf, (void)buf_len;
  if(block_len)
    *block_len = 0;
  return(0);
}

/* Only the DNS dissector fills the first-packet-classification DNS cache; the key of an
   empty cache does not matter. */
u_int64_t fpc_dns_cache_key_from_flow(struct ndpi_flow_struct *flow) {
  (void)flow;
  return(0);
}

/* Public API (ndpi_api.h), used when a flow is serialised: no flow has a QUIC version here,
   so the number is printed as is. */
char *ndpi_quic_version2str(char *buf, int buf_len, u_int32_t version) {
  if(buf == NULL || buf_len <= 1)
    return(NULL);
  snprintf(buf, (size_t)buf_len, "0x%08X", version);
  return(buf);
}

/* Gencore addition (DPI-12): a certificate subject's distinguished name ("C=US, O=Example,
   CN=example.com", the attributes in the certificate's order) matched against nDPI's list of
   certificate subjects (tls_certificate_match in ndpi_content_match.c.inc), so that a caller
   reading certificates itself classifies them as nDPI's TLS dissector would. Returns the
   protocol id, or NDPI_PROTOCOL_UNKNOWN when nothing matches. */
u_int16_t gencore_match_cert_subject(struct ndpi_detection_module_struct *ndpi_struct,
                                     const char *dn, u_int dn_len) {
  u_int32_t val = 0;

  if(!ndpi_struct || !ndpi_struct->tls_cert_subject_automa.ac_automa || !dn || !dn_len)
    return NDPI_PROTOCOL_UNKNOWN;
  if(ndpi_match_string_value(ndpi_struct->tls_cert_subject_automa.ac_automa, (char *)dn, dn_len, &val) != 0)
    return NDPI_PROTOCOL_UNKNOWN;
  return (u_int16_t)val;
}
