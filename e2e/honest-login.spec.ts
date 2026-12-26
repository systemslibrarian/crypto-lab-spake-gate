import { expect, test } from '@playwright/test'
import { createHash, createHmac, hkdfSync, pbkdf2Sync } from 'node:crypto'
import AxeBuilder from '@axe-core/playwright'

test('two honest exchanges derive their own keys from fresh transcripts', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('./#goodday')
  await expect(page.getByRole('heading', { name: 'An honest exchange with each protocol' })).toBeVisible()
  const classroomScope = page.locator('#scope li').filter({ hasText: 'Classroom use.' })
  await expect(classroomScope).toContainText('The honest exchanges run in this browser tab and keep their values in page memory.')
  await expect(classroomScope).toContainText('The page saves a dark-theme value in browser storage.')
  await expect(classroomScope).toContainText('A successful copy places the selected value on your clipboard.')
  expect(await page.evaluate(() => localStorage.getItem('theme'))).toBe('dark')
  await expect(page.locator('#goodday')).toContainText('Both examples use the same fixed classroom password.')
  await expect(page.getByRole('button', { name: /Compute a fresh exchange/ })).toBeVisible()
  const columns = page.locator('.goodday-col')
  const status = page.getByRole('status', { name: 'Exchange sample' })
  await expect(status).toHaveText('Sample 1: both classroom exchanges computed.')
  await expect(page.locator('.goodday')).toContainText('2,000 PBKDF2-HMAC-SHA-256 iterations')
  await expect(page.locator('.goodday')).toContainText('fixed teaching salt')
  await expect(page.locator('.goodday')).toContainText('rerunning samples new ephemeral scalars')
  await expect(page.locator('#matter')).toContainText('1,000–100,000 iterations')
  await expect(page.locator('#matter')).toContainText('when the commissioner indicates it does not already have them')
  await expect(page.locator('#matter')).toContainText('16-byte intermediate Ke')
  await expect(page.locator('#matter')).toContainText('The 32-byte K_shared in the classroom exchange')
  await expect(page.locator('#matter')).toContainText('Device attestation follows initial PASE setup, and operational CASE uses certificates.')
  await expect(page.locator('.goodday')).toContainText('does not send or verify a received MAC')
  await expect(page.locator('.goodday')).toContainText('each peer must verify the other peer’s confirmation')
  await expect(columns.nth(0)).toContainText('RFC 9382 §3.1 shows A sending cA first and B replying with cB')
  await expect(columns.nth(1)).toContainText('RFC 9383 §3.3 has the verifier send confirmV first')
  await expect(columns.nth(0).locator('.wire-label')).toHaveText([
    'client → server (pA)', 'server → client (pB)', 'client confirmation (cA)', 'server confirmation (cB)',
  ])
  await expect(columns.nth(1).locator('.wire-label')).toHaveText([
    'client → server (shareP)', 'server → client (shareV)', 'server confirmation (confirmV)', 'client confirmation (confirmP)',
  ])

  const bytes = (value: string | null) => Buffer.from(value!.split('\n')[0], 'hex')
  const kdfInput = Buffer.concat(['correct-horse-battery-staple', 'client', 'server'].flatMap(value => {
    const data = Buffer.from(value, 'utf8')
    const length = Buffer.alloc(8)
    length.writeBigUInt64LE(BigInt(data.length))
    return [length, data]
  }))
  const groupOrder = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
  const balanced = pbkdf2Sync(kdfInput, 'good-day-salt', 2000, 48, 'sha256')
  const expectedW = BigInt(`0x${balanced.toString('hex')}`) % groupOrder
  const firstHalf = pbkdf2Sync(kdfInput, 'good-day-salt', 2000, 80, 'sha256').subarray(0, 40)
  const expectedW0 = BigInt(`0x${firstHalf.toString('hex')}`) % groupOrder
  const prior: string[] = []
  for (let round = 0; round < 2; round++) {
    for (const index of [0, 1]) {
      const col = columns.nth(index)
      await expect(col.locator('.wire-size')).toHaveText(['65 bytes', '65 bytes', '32 bytes', '32 bytes'])
      const transcript = bytes(await col.locator('.tt-dump code').textContent())
      expect(transcript.readBigUInt64LE(transcript.length - 40)).toBe(32n)
      expect(BigInt(`0x${transcript.subarray(-32).toString('hex')}`)).toBe(index === 0 ? expectedW : expectedW0)
      const digest = createHash('sha256').update(transcript).digest()
      const expected = index === 0
        ? digest.subarray(0, 16)
        : Buffer.from(hkdfSync('sha256', digest, Buffer.alloc(0), 'SharedKey', 32))
      const key = (await col.locator('.sess-key button').getAttribute('title'))!.split('\n')[0]
      expect(key).toBe(expected.toString('hex'))
      const wire = await col.locator('.wire-row button').evaluateAll((nodes) => nodes.map(node => node.getAttribute('title')))
      const confirmKeys = index === 0
        ? Buffer.from(hkdfSync('sha256', digest.subarray(16), Buffer.alloc(0), 'ConfirmationKeys', 32))
        : Buffer.from(hkdfSync('sha256', digest, Buffer.alloc(0), 'ConfirmationKeys', 64))
      const mac = (secret: Buffer, data: Buffer) => createHmac('sha256', secret).update(data).digest('hex')
      const confirmations = index === 0
        ? [mac(confirmKeys.subarray(0, 16), transcript), mac(confirmKeys.subarray(16), transcript)]
        : [mac(confirmKeys.subarray(32), bytes(wire[0])), mac(confirmKeys.subarray(0, 32), bytes(wire[1]))]
      expect(wire.slice(2).map(value => bytes(value).toString('hex'))).toEqual(confirmations)
      if (round > 0) expect(key).not.toBe(prior[index])
      prior[index] = key
    }
    if (round === 0) {
      const balanced = columns.nth(0).locator('details')
      const augmented = columns.nth(1).locator('details')
      const transcriptBefore = await balanced.locator('.tt-dump code').textContent()
      const run = page.getByRole('button', { name: /Compute a fresh exchange/ })
      await balanced.locator('summary').press('Enter')
      await expect(balanced).toHaveJSProperty('open', true)
      await run.press('Enter')
      await expect(run).toBeFocused()
      await expect(status).toHaveText('Sample 2: both classroom exchanges computed.')
      await expect(status).toHaveAttribute('aria-atomic', 'true')
      await expect(balanced).toHaveJSProperty('open', true)
      await expect(augmented).toHaveJSProperty('open', false)
      await expect(balanced.locator('.tt-dump code')).not.toHaveText(transcriptBefore!)
    }
  }
  const { violations } = await new AxeBuilder({ page }).include('.goodday').include('#matter')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  expect(violations).toEqual([])
})

for (const mode of ['unavailable', 'rejected'] as const) {
  test(`clipboard ${mode} reports failure and keeps the original value available`, async ({ page }) => {
    await page.addInitScript((mode) => {
      const value = mode === 'unavailable' ? undefined : {
        writeText: async () => { throw new DOMException('Denied', 'NotAllowedError') },
      }
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value })
    }, mode)
    await page.goto('./#goodday')
    const chip = page.locator('.goodday .sess-key button').first()
    const original = await chip.textContent()
    const title = await chip.getAttribute('title')
    await chip.click()
    await expect(chip).toHaveText('copy unavailable')
    await expect(chip).not.toHaveClass(/copied/)
    await expect(chip).toHaveAttribute('title', title!)
    await expect(chip).toHaveText(original!)
  })
}


test('the mask walkthrough distinguishes one share, the full exchange, and the shared point', async ({ page }) => {
  await page.goto('./#mask')
  const mask = page.locator('#mask')
  const next = mask.getByRole('button', { name: /Next/ })
  await next.click()
  await expect(mask.locator('.step-body')).toContainText('length-prefixed UTF-8 fields for the classroom password, client identity and server identity')
  await expect(mask.locator('.step-body')).toContainText('fixed teaching salt “mask-panel-salt”')
  const maskHex = await mask.locator('.hex-row').filter({ hasText: 'w·M (mask)' })
    .getByRole('button').getAttribute('title')
  // Independent PBKDF2-HMAC-SHA-256 and affine P-256 calculation for the fixed classroom inputs.
  expect(maskHex?.split('\n')[0]).toBe('045ef48f470a81463142d61ff982664b602217c7c8cf7e6c4ece909fd5a0629db2cdd51efd992bafe36fd9a18ac0f7882a365f92cee5f5e8fcde3313708adc8de3')
  await next.click()
  await expect(mask.locator('.observer-box')).toBeVisible()
  await expect(mask.locator('.observer-box')).toContainText('Public share shown at this step')
  await expect(mask.locator('.observer-box')).toContainText('confirmation messages')
  await expect(mask.locator('.step-body')).toContainText('samples a nonzero secret scalar')
  await next.click()
  await expect(mask.locator('.observer-box')).toBeHidden()
  await next.click()
  await expect(mask.locator('.step-title')).toContainText('compute the same shared point')
})

test('the registration comparison distinguishes exposed client and server roles', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('.')
  const table = page.locator('#comparison .cmp-table')
  await expect(table).toContainText('The client can derive w0 and w1 from the password for login.')
  await expect(table).toContainText('The registration record sent to the verifier contains w0 and L.')
  await expect(table).toContainText('The stolen record exposes the verifier role')
  await expect(table).toContainText('does not directly provide the client credential')
  await expect(table).toContainText('Server impersonation also depends on exposure of the server authentication key')
  await expect(table).toContainText('The server evaluates a blinded input using its OPRF key.')
  await expect(table).toContainText('the configured stretching function locally')
  await expect(table).toContainText('verifies the envelope')
  const registration = page.locator('#compromise')
  await expect(registration).toContainText('Compare attempts to impersonate the client')
  await expect(registration).toContainText('The server uses both w0 and L = w1·P as its verifier record. Protect both values.')
  await expect(registration).toContainText('The client uses the scalar w1, which the record does not directly contain.')
  const scan = await new AxeBuilder({ page }).include('#comparison').include('#compromise .store-note')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  expect(scan.violations).toEqual([])
})

test('mask stepper keeps focus at its endpoints and distinguishes a point from a key', async ({ page }) => {
  await page.goto('./#mask')
  const mask = page.locator('#mask')
  const next = mask.getByRole('button', { name: /Next/ })
  const back = mask.getByRole('button', { name: /Back/ })
  const currentStep = mask.locator('.step-announcement')
  await expect(currentStep).toHaveAttribute('role', 'status')
  await next.press('Enter')
  await expect(next).toBeFocused()
  await expect(currentStep).toHaveText('Step 2 of 5. She blinds it with the password.')
  for (let i = 0; i < 3; i++) await next.press('Enter')
  await expect(currentStep).toHaveText('Step 5 of 5. Both sides compute the same shared point.')
  await expect(mask.locator('.step-counter')).toHaveText('Step 5 of 5')
  await expect(back).toBeFocused()
  await expect(mask.locator('.k-compare')).toContainText('same shared point K')
  await expect(mask.locator('.k-compare')).toContainText('session key is derived later')
  await expect(mask.locator('.k-compare')).not.toContainText('derived the same key')
  for (let i = 0; i < 4; i++) await back.press('Enter')
  await expect(next).toBeFocused()
  await expect(currentStep).toHaveText('Step 1 of 5. Alice computes a real Diffie–Hellman share.')
  await expect(mask.locator('.k-compare')).toBeEmpty()
  await expect(page.locator('.goodday')).toContainText('one participant-local transcript per protocol')
  const { violations } = await new AxeBuilder({ page }).include('#mask')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  expect(violations).toEqual([])
})

test('the opening lesson distinguishes passive observation from profile-specific password setup', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('./#intro')
  const intro = page.locator('#intro')
  const scope = page.locator('#scope')
  await scope.getByText('Show the four live known-answer checks', { exact: true }).click()
  await expect(scope.locator('.kat-row.ok')).toHaveCount(4)
  await expect(scope).toContainText('checks one share and one confirmation MAC from each RFC example.')
  await expect(scope).toContainText('declares the ^2.4.0 range')
  await expect(scope).toContainText('the lockfile selects the exact version used for the build')
  await expect(scope.locator('.kat-details')).toContainText('The RFC examples start with password-derived scalars already supplied.')
  await expect(scope.locator('.kat-details')).toContainText('These checks cover the displayed shares and MACs. Password setup and peer verification are separate steps.')

  await expect(intro).toContainText('A passive recording of an honest exchange')
  await expect(intro).toContainText('both sides use the same password-derived value w')
  await expect(scope).toContainText('Each protocol profile sets its own salt and iteration requirements')
  await expect(scope).toContainText('a random salt per device and allows 1,000–100,000 iterations')
  await expect(scope).not.toContainText('far more iterations')
  const { violations } = await new AxeBuilder({ page }).include('#intro').include('#scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  expect(violations).toEqual([])
})

test('a failed fresh exchange clears old evidence and allows retry', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('./#goodday')
  const panel = page.locator('.goodday')
  const run = panel.getByRole('button', { name: /Compute a fresh exchange/ })
  const status = panel.getByRole('status', { name: 'Exchange sample' })
  const transcripts = panel.locator('.goodday-col details')
  await expect(panel.locator('.sess-key')).toHaveCount(2)
  await transcripts.nth(1).locator('summary').press('Enter')
  await expect(transcripts.nth(1)).toHaveAttribute('open', '')
  const prior = await transcripts.nth(1).locator('.tt-dump code').textContent()
  await page.evaluate(() => {
    const random = crypto.getRandomValues.bind(crypto)
    crypto.getRandomValues = () => {
      crypto.getRandomValues = random
      throw new DOMException('Classroom randomness unavailable', 'OperationError')
    }
  })

  await run.press('Enter')
  await expect(status).toContainText('The fresh exchange could not be computed. Sample 2 has no results.')
  await expect(panel.locator('.goodday-col')).toHaveCount(0)
  await expect(panel.locator('.goodday-takeaway')).toBeHidden()
  await expect(run).toBeFocused()

  await run.press('Enter')
  await expect(panel.locator('.sess-key')).toHaveCount(2)
  await expect(status).toHaveText('Sample 3: both classroom exchanges computed.')
  await expect(panel.locator('.goodday-takeaway')).toBeVisible()
  await expect(transcripts.nth(0)).not.toHaveAttribute('open')
  await expect(transcripts.nth(1)).toHaveAttribute('open', '')
  await expect(transcripts.nth(1).locator('.tt-dump code')).not.toHaveText(prior!)
  await expect(run).toBeFocused()
  const scan = await new AxeBuilder({ page }).include('.goodday')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
  expect(scan.violations).toEqual([])
})

test('a failed fresh mask sample clears the previous shared point and supports retry', async ({ page }) => {
  const errors: string[] = []
  page.on('pageerror', (error) => errors.push(error.message))
  await page.goto('./#mask')
  const mask = page.locator('#mask')
  const next = mask.getByRole('button', { name: /Next/ })
  const fresh = mask.getByRole('button', { name: /Fresh ephemerals/ })
  for (let i = 0; i < 4; i++) await next.press('Enter')
  await expect(mask.locator('.k-compare')).toContainText('same shared point K')
  await page.evaluate(() => {
    const random = crypto.getRandomValues.bind(crypto)
    crypto.getRandomValues = () => {
      crypto.getRandomValues = random
      throw new DOMException('Classroom randomness unavailable', 'OperationError')
    }
  })
  await fresh.press('Enter')
  await expect(mask.getByRole('status').filter({ hasText: 'No new mask sample was created' })).toBeVisible()
  await expect(mask.locator('.k-compare')).toBeEmpty()
  await expect(mask.locator('.hex-rows')).toBeEmpty()
  await expect(next).toBeDisabled()
  await expect(fresh).toBeFocused()
  const { violations } = await new AxeBuilder({ page }).include('#mask')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  expect(violations).toEqual([])
  await fresh.press('Enter')
  await expect(mask.locator('.step-counter')).toHaveText('Step 1 of 5')
  await expect(next).toBeEnabled()
  await expect(mask.locator('.k-compare')).toBeEmpty()
  expect(errors).toEqual([])
})

test('an unavailable first mask sample leaves the lesson usable', async ({ page }) => {
  await page.addInitScript(() => {
    const random = crypto.getRandomValues.bind(crypto)
    let scalarDraws = 0
    crypto.getRandomValues = (bytes) => {
      if (bytes?.byteLength === 48 && ++scalarDraws === 6) {
        // The curve check draws once, then the two honest exchanges draw twice each.
        // Refuse the first draw for the mask sample.
        throw new DOMException('Classroom randomness unavailable', 'OperationError')
      }
      return random(bytes)
    }
  })
  const errors: string[] = []
  page.on('pageerror', error => errors.push(error.message))
  await page.goto('./#mask')
  await expect(page.getByRole('heading', { name: 'SPAKE Gate', exact: true })).toBeVisible()
  await expect(page.locator('#goodday .sess-key')).toHaveCount(2)
  await expect(page.locator('#matter')).toBeAttached()

  const mask = page.locator('#mask')
  const next = mask.getByRole('button', { name: /Next/ })
  const fresh = mask.getByRole('button', { name: /Fresh ephemerals/ })
  await expect(mask.getByText('No current sample', { exact: true })).toBeVisible()
  await expect(mask.getByRole('status').filter({ hasText: 'No new mask sample was created' })).toBeVisible()
  await expect(mask.locator('.hex-rows')).toBeEmpty()
  await expect(mask.locator('.k-compare')).toBeEmpty()
  await expect(next).toBeDisabled()
  const { violations } = await new AxeBuilder({ page }).include('#mask')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  expect(violations).toEqual([])

  await fresh.press('Enter')
  await expect(fresh).toBeFocused()
  await expect(mask.locator('.step-counter')).toHaveText('Step 1 of 5')
  await expect(next).toBeEnabled()
  await expect(mask.locator('.k-compare')).toBeEmpty()
  expect(errors).toEqual([])
})

test('mask point copying announces the current keyboard request across steps', async ({ page }) => {
  await page.addInitScript(() => {
    let count = 0
    let finish: (() => void) | undefined
    window.addEventListener('finish-point-copy', () => finish?.())
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: async () => {
        count++
        if (count === 1) throw new DOMException('Denied', 'NotAllowedError')
        if (count === 2) await new Promise<void>(resolve => { finish = resolve })
      } },
    })
  })
  await page.goto('./#mask')
  const mask = page.locator('#mask')
  const status = mask.getByRole('status', { name: 'Point copy' })
  const currentPoint = mask.locator('.hex-rows button').first()
  await currentPoint.press('Enter')
  await expect(status).toContainText('copy unavailable')
  await expect(currentPoint).toBeFocused()
  await currentPoint.press('Enter')
  await expect(currentPoint).toHaveAttribute('aria-disabled', 'true')
  const next = mask.getByRole('button', { name: /Next/ })
  await next.press('Enter')
  await expect(status).toBeEmpty()
  await currentPoint.press('Enter')
  await expect(status).toContainText('A copy is in progress')
  await page.evaluate(() => window.dispatchEvent(new Event('finish-point-copy')))
  await expect(status).toHaveText('Ready to copy a value from the current sample.')
  await currentPoint.press('Enter')
  await expect(status).toContainText('copied')
  await expect(currentPoint).toBeFocused()
  const { violations } = await new AxeBuilder({ page }).include('#mask')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  expect(violations).toEqual([])
})
