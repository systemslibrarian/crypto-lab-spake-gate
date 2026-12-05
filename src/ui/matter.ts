// Matter onboarding codes carry the setup passcode used in PASE.

import { el } from './dom.ts'

export function buildMatterPanel(): HTMLElement {
  return el('div', { class: 'matter' }, [
    el('div', { class: 'matter-grid' }, [
      el('div', { class: 'matter-qr', 'aria-hidden': 'true' }, [
        el('div', { class: 'qr-face' }, [
          el('span', { class: 'qr-emoji', text: '🔳' }),
        ]),
        el('span', { class: 'qr-cap', text: 'onboarding code carries the passcode' }),
      ]),
      el('div', { class: 'matter-text' }, [
        el('p', {
          text: 'The Matter commissioner extracts the setup passcode from the QR payload or manual pairing code. These onboarding formats also encode commissioning data, such as a discriminator. The setup passcode is the password input to SPAKE2+ in Matter’s Passcode-Authenticated Session Establishment (PASE).',
        }),
        el('ul', { class: 'matter-list', role: 'list' }, [
          el('li', { role: 'listitem', text: 'The device uses a SPAKE2+ verifier (w0, L) derived from the passcode through PBKDF2 and group arithmetic. Matter Core 1.3 specifies 1,000–100,000 iterations, with the count and salt supplied as pairing parameters. The classroom example uses its own fixed setup inputs.' }),
          el('li', { role: 'listitem', text: 'The commissioner uses the passcode to derive the prover inputs. The peers use confirmations before accepting the session.' }),
          el('li', { role: 'listitem', text: 'Matter can use Thread for connectivity. PASE is part of Matter application commissioning. Thread network commissioning is a separate procedure.' }),
        ]),
        el('a', {
          href: 'https://csa-iot.org/wp-content/uploads/2024/05/matter-1-3-core-specification.pdf',
          text: 'Matter Core 1.3, §§3.9, 4.14.1 and 5.1',
        }),
      ]),
    ]),
    el('p', {}, [
      el('span', { class: 'scope-note-tag', text: 'WHAT THIS ISN’T' }),
      el('span', {
        text: ' We do not implement the Matter commissioning protocol (PASE session establishment, certificate exchange, etc.) — only the SPAKE2+ core it is built on.',
      }),
    ]),
  ])
}
