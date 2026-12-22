import { readFileSync } from 'node:fs'
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments'
import { describe, expect, it } from 'vitest'

import {
  ORDER,
  bytesToHex,
  bytesToScalar,
  bytesToScalarMod,
  concatBytes,
  encodePoint,
  hexToBytes,
  scalarToBytes32,
} from '../spake/group.ts'
import { DEMO_PBKDF2_ITERS, deriveSpake2PlusHalves, deriveSpake2PlusRecord, deriveSpake2W } from '../spake/password.ts'
import { spake2Run } from '../spake/spake2.ts'
import { spake2PlusRun } from '../spake/spake2plus.ts'
import { element, utf8 } from '../spake/transcript.ts'
import {
  GUESS_LIMIT,
  INFO_LIMIT,
  INPUT_LIMIT,
  PASSWORD_LIMIT,
  SECRET_LENGTH,
  STRETCHED_LENGTH,
  WORDS,
  createStolenRecordsChallenge,
  evaluateLogins,
  explainLogins,
  listedPassword,
  randomPassword,
  stealRecords,
  type Answer,
  type Exercise,
  type Theft,
} from './stolen-records.ts'

type Values = Record<string, string>
/** Values computed with OpenSSL, and the examples printed in RFC 9382 and RFC 9383. */
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/stolen-records.json', import.meta.url), 'utf8'),
) as Record<'spake2' | 'spake2plus' | 'wrong_guess' | 'rfc9382_appendix_b' | 'rfc9383_appendix_c', Values>

const scalar = (hex: string): bigint => bytesToScalar(hexToBytes(hex))
const hex = (value: unknown): string => bytesToHex(value as Uint8Array)

/** The two fixed users of the fixture, registered by the lab's own code. */
const theft: Theft = {
  balanced: {
    client: fixture.spake2.client!,
    server: fixture.spake2.server!,
    w: deriveSpake2W(fixture.spake2.password!, fixture.spake2.client!, fixture.spake2.server!, fixture.spake2.salt!),
  },
  augmented: {
    client: fixture.spake2plus.client!,
    server: fixture.spake2plus.server!,
    salt: fixture.spake2plus.salt!,
    record: deriveSpake2PlusRecord(
      fixture.spake2plus.password!, fixture.spake2plus.client!, fixture.spake2plus.server!, fixture.spake2plus.salt!,
    ),
  },
}
const right: Answer = { secret: hexToBytes(fixture.spake2.w!), password: fixture.spake2plus.password! }

type Record2 = { client: string; server: string; w: Uint8Array }
type Record2Plus = { client: string; server: string; salt: string; iterations: number; w0: Uint8Array; L: Uint8Array }
type Info = { words: string[]; spake2: Record2; spake2plus: Record2Plus }
const info = async (game: StudentGame<Answer>): Promise<Info> => await game.oracles.info!(null) as unknown as Info
const pack = (...parts: string[]): Uint8Array => concatBytes(...parts.map((part) => element(utf8(part))))

/** The attack of the worked solution. The control leaves out the search. */
async function attack(game: StudentGame<Answer>, search = true, words = WORDS): Promise<unknown> {
  const { spake2, spake2plus } = await info(game)
  if (!search) return [spake2.w, hex(spake2plus.w0)]
  const inputs = words.map((word) => pack(word, spake2plus.client, spake2plus.server))
  const outputs = await game.oracles.pbkdf2!(inputs) as Uint8Array[]
  const found = outputs.findIndex((output) =>
    hex(scalarToBytes32(bytesToScalarMod(output.slice(0, 40)))) === hex(spake2plus.w0))
  return [spake2.w, words[found] ?? 'not found']
}

async function play(exercise: Exercise, search = true): Promise<{ won: boolean; title: string; detail: string }> {
  const game = createStolenRecordsChallenge(exercise)
  return game.finish(game.parseResult(await attack(game, search)))
}

// Key stretching is slow on purpose, so the tests get more time than usual on a busy computer.
describe('Stolen records Challenge', { timeout: 60_000 }, () => {
  it('pins the limits, the word list and the values that info() discloses', async () => {
    expect([INFO_LIMIT, GUESS_LIMIT, INPUT_LIMIT, PASSWORD_LIMIT, SECRET_LENGTH, STRETCHED_LENGTH])
      .toEqual([8, 128, 256, 64, 32, 80])
    expect(DEMO_PBKDF2_ITERS).toBe(2000)
    expect(WORDS).toHaveLength(64)
    expect(new Set(WORDS).size).toBe(64)
    expect(WORDS.every((word) => /^[a-z0-9]{5,11}$/.test(word))).toBe(true)

    for (const exercise of ['weak-password', 'strong-password'] as const) {
      const given = await info(createStolenRecordsChallenge(exercise, { theft }))
      expect(given.words).toEqual([...WORDS])
      expect({ ...given.spake2, w: hex(given.spake2.w) }).toEqual({
        client: fixture.spake2.client, server: fixture.spake2.server, w: fixture.spake2.w,
      })
      expect({ ...given.spake2plus, w0: hex(given.spake2plus.w0), L: hex(given.spake2plus.L) }).toEqual({
        client: fixture.spake2plus.client,
        server: fixture.spake2plus.server,
        salt: fixture.spake2plus.salt,
        iterations: 2000,
        w0: fixture.spake2plus.w0,
        L: fixture.spake2plus.L,
      })
    }
  })

  it('reproduces the OpenSSL values and the examples printed in both RFCs', async () => {
    expect(hex(scalarToBytes32(theft.balanced.w))).toBe(fixture.spake2.w)
    expect(hex(scalarToBytes32(theft.augmented.record.w0))).toBe(fixture.spake2plus.w0)
    expect(hex(encodePoint(theft.augmented.record.L))).toBe(fixture.spake2plus.L)
    for (const user of [fixture.spake2plus, fixture.wrong_guess]) {
      const halves = deriveSpake2PlusHalves(user.password!, user.client!, user.server!, user.salt!)
      expect(hex(scalarToBytes32(halves.w0))).toBe(user.w0)
      expect(hex(scalarToBytes32(halves.w1))).toBe(user.w1)
    }

    const b = fixture.rfc9382_appendix_b
    const spake2 = spake2Run({ idA: b.A!, idB: b.B!, w: scalar(b.w!), x: scalar(b.x!), y: scalar(b.y!) })
    expect([hex(encodePoint(spake2.pA)), hex(encodePoint(spake2.pB)), hex(spake2.TT), hex(spake2.confirmA)])
      .toEqual([b.pA, b.pB, b.TT, b['A conf']])
    const c = fixture.rfc9383_appendix_c
    const plus = spake2PlusRun({
      context: c.context!, idProver: c.idProver!, idVerifier: c.idVerifier!,
      w0: scalar(c.w0!), w1: scalar(c.w1!), x: scalar(c.x!), y: scalar(c.y!),
    })
    expect([hex(encodePoint(plus.L)), hex(encodePoint(plus.shareP)), hex(plus.TT), hex(plus.confirmP)])
      .toEqual([c.L, c.shareP, c.TT, c['HMAC(K_confirmP, shareV)']])
  })

  it('stretches every guess with the stolen salt and the iteration count of the lab', async () => {
    const game = createStolenRecordsChallenge('weak-password', { theft })
    const users = [fixture.spake2plus, fixture.wrong_guess]
    const inputs = users.map((user) => pack(user.password!, user.client!, user.server!))
    expect(inputs.map(hex)).toEqual(users.map((user) => user.password_input))
    const outputs = await game.oracles.pbkdf2!(inputs) as Uint8Array[]
    expect(outputs.map(hex)).toEqual(users.map((user) => user.pbkdf2_output))
  })

  it('is won by the attack in fresh games, and never without the search', async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      expect(await play('weak-password')).toMatchObject({ won: true, title: 'Both servers let you in' })
      expect(await play('weak-password', false)).toMatchObject({ won: false, title: 'Only the SPAKE2 server let you in' })
    }
  })

  it('leaves only the SPAKE2 login when the password is not on the list', async () => {
    const lost = await play('strong-password')
    expect(lost).toMatchObject({ won: false, title: 'Only the SPAKE2 server let you in' })
    expect(lost.detail).toContain('You tested 64 guesses against the SPAKE2+ record.')
  })

  it('registers two new users with new names, salts, passwords and records in every game', async () => {
    for (const exercise of ['weak-password', 'strong-password'] as const) {
      const [first, second] = [stealRecords(exercise), stealRecords(exercise)]
      const names = [first.balanced.client, first.augmented.client, second.balanced.client, second.augmented.client]
      expect(new Set(names).size).toBe(4)
      expect(names.every((name) => /^user-[0-9a-f]{6}$/.test(name))).toBe(true)
      expect(first.augmented.salt).toMatch(/^[0-9a-f]{16}$/)
      expect(first.augmented.salt).not.toBe(second.augmented.salt)
      expect(first.balanced.w).not.toBe(second.balanced.w)
      expect(first.augmented.record.w0).not.toBe(second.augmented.record.w0)
      // A credential from one game is worth nothing in the next one.
      expect(evaluateLogins({ secret: scalarToBytes32(first.balanced.w), password: 'x' }, second).spake2Accepts).toBe(false)

      // Two games of the page really use two different thefts.
      const [one, two] = [
        await info(createStolenRecordsChallenge(exercise)), await info(createStolenRecordsChallenge(exercise)),
      ]
      expect(one.spake2.client).not.toBe(two.spake2.client)
      expect(hex(one.spake2.w)).not.toBe(hex(two.spake2.w))
      expect(one.spake2plus.client).not.toBe(two.spake2plus.client)
      expect(one.spake2plus.salt).not.toBe(two.spake2plus.salt)
      expect(hex(one.spake2plus.w0)).not.toBe(hex(two.spake2plus.w0))
      expect(hex(one.spake2plus.L)).not.toBe(hex(two.spake2plus.L))
    }
  })

  it('chooses the SPAKE2+ password from the list, or 20 random characters', () => {
    const listed = Array.from({ length: 2000 }, listedPassword)
    // Every word is missing from 2000 fair draws with probability 64 * (63/64)^2000 < 2e-12.
    expect(new Set(listed)).toEqual(new Set(WORDS))
    const strong = Array.from({ length: 50 }, randomPassword)
    expect(new Set(strong).size).toBe(50)
    expect(strong.every((password) => /^[A-Za-z0-9_-]{20}$/.test(password))).toBe(true)
  })

  it('registers a listed password in the first exercise only', async () => {
    const found = async (exercise: Exercise): Promise<unknown> =>
      (await attack(createStolenRecordsChallenge(exercise)) as unknown[])[1]
    expect(WORDS).toContain(await found('weak-password'))
    expect(await found('strong-password')).toBe('not found')
  })

  it('needs the SPAKE2 login and the SPAKE2+ login, each on its own', () => {
    const wrong = { secret: hexToBytes(fixture.spake2plus.w0!), password: 'letmein' }
    expect(evaluateLogins(right, theft)).toEqual({ spake2Accepts: true, spake2PlusAccepts: true, won: true })
    expect(evaluateLogins({ ...right, password: wrong.password }, theft))
      .toEqual({ spake2Accepts: true, spake2PlusAccepts: false, won: false })
    expect(evaluateLogins({ ...right, secret: wrong.secret }, theft))
      .toEqual({ spake2Accepts: false, spake2PlusAccepts: true, won: false })
    expect(evaluateLogins(wrong, theft)).toEqual({ spake2Accepts: false, spake2PlusAccepts: false, won: false })
  })

  it('refuses the numbers 0 and w + 1 as a normal loss', () => {
    const accepts = (value: bigint): boolean => evaluateLogins(
      { secret: hexToBytes(value.toString(16).padStart(64, '0')), password: 'x' }, theft,
    ).spake2Accepts
    expect([0n, ORDER, theft.balanced.w + 1n].map(accepts)).toEqual([false, false, false])
    expect(accepts(theft.balanced.w)).toBe(true)
  })

  it('says in plain words what each server decided and how many guesses were tested', () => {
    const explain = (answer: Answer, exercise: Exercise = 'weak-password', guesses = 0): string => {
      const { title, detail } = explainLogins(evaluateLogins(answer, theft), answer, theft, exercise, guesses)
      return `${title}. ${detail}`
    }
    const { secret, password } = right
    const other = new Uint8Array(32).fill(7)
    expect(explain(right, 'weak-password', 64)).toBe('Both servers let you in. SPAKE2: your 32 bytes logged in as user-1a2b3c. SPAKE2+: the password “trustno1” logged in as user-4d5e6f. You tested 64 guesses against the SPAKE2+ record.')
    expect(explain({ secret, password: 'letmein' }, 'weak-password', 1)).toBe('Only the SPAKE2 server let you in. SPAKE2: your 32 bytes logged in as user-1a2b3c. SPAKE2+: “letmein” is on the list, but it is not the password of user-4d5e6f. You tested 1 guess against the SPAKE2+ record.')
    expect(explain({ secret: other, password })).toBe('Only the SPAKE2+ server let you in. SPAKE2: your 32 bytes are not the secret value of user-1a2b3c. SPAKE2+: the password “trustno1” logged in as user-4d5e6f. You tested no guess.')
    expect(explain({ secret: other, password: 'not found' })).toBe('Both servers refused the login. SPAKE2: your 32 bytes are not the secret value of user-1a2b3c. SPAKE2+: “not found” is not on the list, so it is not the password of user-4d5e6f. You tested no guess.')
    expect(explain({ secret, password: 'letmein' }, 'strong-password')).toContain('SPAKE2+: “letmein” is not the password of user-4d5e6f. That password is 20 random characters, so it is not on the list.')
  })

  it('stops the game on wrong calls to info() and pbkdf2()', async () => {
    const fresh = (): StudentGame<Answer> => createStolenRecordsChallenge('weak-password', { theft })
    await expect(fresh().oracles.info!('w')).rejects.toThrow(/nothing between the parentheses/)
    const busy = fresh()
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info!([])
    await expect(busy.oracles.info!([])).rejects.toThrow(/at most 8 calls/)

    for (const [argument, says] of [
      [utf8('password'), /needs a list of byte strings/],
      ['password', /needs a list of byte strings/],
      [[], /at least one byte string/],
      [['password'], /item 0 must be bytes/],
      [[utf8('a'), 7], /item 1 must be bytes/],
      [[new Uint8Array(0)], /item 0 must have 1 to 256 bytes, but it has 0/],
      [[utf8('a'), new Uint8Array(257)], /item 1 must have 1 to 256 bytes, but it has 257/],
    ] as const) {
      const game = fresh()
      await expect(game.oracles.pbkdf2!(argument)).rejects.toThrow(says)
      await expect(game.oracles.info!(null)).rejects.toThrow(/ended/)
    }
    expect(await fresh().oracles.pbkdf2!([new Uint8Array(256)])).toHaveLength(1)
  })

  it('counts every input as one guess and stops above 128 guesses', async () => {
    const game = createStolenRecordsChallenge('weak-password', { theft })
    const batch = Array.from({ length: 64 }, (_, index) => Uint8Array.of(index))
    for (let round = 0; round < 2; round += 1) expect(await game.oracles.pbkdf2!(batch)).toHaveLength(64)
    await expect(game.oracles.pbkdf2!([Uint8Array.of(1)])).rejects.toThrow(/allows 128 queries in total.*brings your total to 129/)
  })

  it('accepts only 32 bytes and a password of 1 to 64 printable characters', () => {
    const { parseResult } = createStolenRecordsChallenge('weak-password', { theft })
    const secret = new Uint8Array(32)
    expect(parseResult([secret, ' ~'])).toEqual({ secret, password: ' ~' })
    expect(parseResult([secret, 'x'.repeat(64)]).password).toHaveLength(64)
    for (const [raw, says] of [
      [secret, /must return two values/],
      ['password', /must return two values/],
      [[secret], /must return two values/],
      [[secret, 'a', 'b'], /must return two values/],
      [{ secret, password: 'a' }, /must return two values/],
      [['password', secret], /first value that you return must be bytes/],
      [[[1, 2, 3], 'a'], /first value that you return must be bytes/],
      [[new Uint8Array(31), 'a'], /exactly 32 bytes, but it has 31/],
      [[new Uint8Array(33), 'a'], /exactly 32 bytes, but it has 33/],
      [[secret, utf8('a')], /second value that you return must be text/],
      [[secret, null], /second value that you return must be text/],
      [[secret, ''], /1 to 64 characters/],
      [[secret, 'x'.repeat(65)], /1 to 64 characters/],
      [[secret, 'caf\u00e9'], /1 to 64 characters/],
      [[secret, 'a\n'], /1 to 64 characters/],
    ] as const) {
      expect(() => parseResult(raw)).toThrow(says)
    }
  })

  it('records both decisions and the number of guesses after the game', async () => {
    const game = createStolenRecordsChallenge('weak-password', { theft })
    await game.oracles.pbkdf2!([Uint8Array.of(1)])
    const answer = game.parseResult(await attack(game))
    expect((await game.finish(answer)).record).toEqual({
      exercise: 'weak-password',
      spake2_user: 'user-1a2b3c',
      spake2_server_accepts: true,
      spake2plus_user: 'user-4d5e6f',
      spake2plus_server_accepts: true,
      returned_password: 'trustno1',
      guesses_tested: 65,
    })
  })
})
