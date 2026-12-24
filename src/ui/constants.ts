// Public parameter provenance and the scope of the checks performed here.

import { el, hexChip } from './dom.ts'
import {
  M,
  N,
  M_COMPRESSED,
  N_COMPRESSED,
  M_SEED,
  N_SEED,
  encodePoint,
  bytesToHex,
} from '../spake/group.ts'

export function buildConstantsPanel(): HTMLElement {
  const copyStatus = el('p', {
    class: 'sr-only', role: 'status', 'aria-label': 'Point encoding copy', 'aria-atomic': 'true',
  })
  const row = (
    name: string,
    seed: string,
    compressed: string,
    uncompressed: string,
  ) =>
    el('div', { class: 'const-card' }, [
      el('h3', { class: 'const-name', text: name }),
      el('div', { class: 'const-field' }, [
        el('span', { class: 'const-label', text: 'RFC SHA-256 candidate-decoding seed' }),
        el('code', { class: 'seed', text: seed }),
      ]),
      el('div', { class: 'const-field' }, [
        el('span', { class: 'const-label', text: 'RFC compressed point loaded and curve-checked by this demo' }),
        hexChip(compressed, `${name} compressed`, copyStatus),
      ]),
      el('div', { class: 'const-field' }, [
        el('span', { class: 'const-label', text: 'Uncompressed encoding used in SPAKE2+ TT' }),
        hexChip(uncompressed, `${name} uncompressed`, copyStatus),
      ]),
    ])

  return el('div', { class: 'constants' }, [
    copyStatus,
    el('div', { class: 'const-grid' }, [
      row('M', M_SEED, M_COMPRESSED, bytesToHex(encodePoint(M))),
      row('N', N_SEED, N_COMPRESSED, bytesToHex(encodePoint(N))),
    ]),
    el('div', { class: 'rule-box' }, [
      el('span', { class: 'rule-tag', text: 'TWO PROTOCOL PROFILES' }),
      el('p', { text: 'Both profiles use the same published P-256 points. Balanced SPAKE2 (RFC 9382) uses M and N in its shares. Its key-derivation transcript TT contains the identities, shares, shared point K, and scalar w.' }),
      el('p', { text: 'Augmented SPAKE2+ (RFC 9383) also includes M and N in TT, along with the context, identities, shares, Z, V, and w0. RFC 9383 §3.3 explicitly allows the adversary to know the discrete logarithm of N under its proof assumptions.' }),
      el('p', {}, [
        'The public seeds document parameter provenance. The RFCs generate SHA-256 candidates and decode a valid point. See ',
        el('a', { href: 'https://www.rfc-editor.org/rfc/rfc9382.html#appendix-A', text: 'RFC 9382 Appendix A' }),
        ' and ',
        el('a', { href: 'https://www.rfc-editor.org/rfc/rfc9383.html#appendix-B', text: 'RFC 9383 Appendix B' }),
        '.',
      ]),
    ]),
    el('p', {
      class: 'scope-note',
    }, [
      el('span', { class: 'scope-note-tag', text: 'WHAT THE PAGE CHECKS' }),
      el('span', {
        text: ' The browser loads the published points and checks curve membership. The derivation is documented separately. Point validation alone establishes membership.',
      }),
    ]),
  ])
}
