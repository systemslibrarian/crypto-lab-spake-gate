/**
 * Challenge game: log in with two stolen server records.
 *
 * Every game registers two new users with the lab's own registration code. The SPAKE2 server
 * stores w. The SPAKE2+ server stores w0 and L = w1·P. The student receives both records and a list
 * of common passwords, and returns the secret value of the SPAKE2 client and the password of the
 * SPAKE2+ user. The lab's own verifiers then run one login for each. Nothing here re-implements
 * their rules.
 *
 * PBKDF2 is missing in the page's Python, so the game offers it as a counted helper: one guess for
 * every input.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments'

import wordlist from '../../python/wordlist.txt?raw'
import {
  spake2ImpersonateWithStolenW,
  spake2PlusImpersonateWithRecoveredHalves,
} from '../attack/offline.ts'
import { bytesToHex, bytesToScalarMod, encodePoint, randomScalar, scalarToBytes32 } from '../spake/group.ts'
import {
  DEMO_PBKDF2_ITERS,
  deriveSpake2PlusHalves,
  deriveSpake2PlusRecord,
  deriveSpake2W,
  type Spake2PlusServerRecord,
} from '../spake/password.ts'
import { utf8 } from '../spake/transcript.ts'

/** Which password the SPAKE2+ user has: one from the list, or random characters. */
export type Exercise = 'weak-password' | 'strong-password'

/** The public list. The Python kit reads the same file. */
export const WORDS: readonly string[] = wordlist.trim().split(/\s+/)
/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8
/** Guesses in one game: twice the list. It only keeps the page fast. */
export const GUESS_LIMIT = 128
/** The longest input of one guess, in bytes. */
export const INPUT_LIMIT = 256
/** w is a number below the group order, written as 32 bytes, big-endian. */
export const SECRET_LENGTH = 32
export const PASSWORD_LIMIT = 64
/** Two 40-byte halves, one for w0 and one for w1 (RFC 9383, section 3.2). */
export const STRETCHED_LENGTH = 80
/** Bound into the SPAKE2+ transcript of every login in this game (RFC 9383, section 3.3). */
const CONTEXT = 'crypto-lab-spake-gate challenge'

/** One SPAKE2 user as the robbed server knows them. */
export interface BalancedUser {
  readonly client: string
  readonly server: string
  readonly w: bigint
}

/** One SPAKE2+ user as the robbed server knows them. */
export interface AugmentedUser {
  readonly client: string
  readonly server: string
  readonly salt: string
  readonly record: Spake2PlusServerRecord
}

export interface Theft {
  readonly balanced: BalancedUser
  readonly augmented: AugmentedUser
}

export interface Answer {
  /** The secret value that the SPAKE2 client uses. */
  readonly secret: Uint8Array
  /** The password of the SPAKE2+ user. */
  readonly password: string
}

export interface LoginEvaluation {
  /** The SPAKE2 server accepted a login with the returned secret value. */
  readonly spake2Accepts: boolean
  /** The SPAKE2+ server accepted a login with the returned password. */
  readonly spake2PlusAccepts: boolean
  readonly won: boolean
}

const randomBytes = (length: number): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(length))
const randomUser = (): string => `user-${bytesToHex(randomBytes(3))}`
const randomSalt = (): string => bytesToHex(randomBytes(8))

/** 20 random characters: 15 random bytes in base64url. No list contains such a password. */
export function randomPassword(): string {
  return btoa(String.fromCharCode(...randomBytes(15))).replace(/\+/g, '-').replace(/\//g, '_')
}

/** One word of the list. Every word is equally likely, because 256 is a multiple of 64. */
export function listedPassword(): string {
  return WORDS[randomBytes(1)[0]! % WORDS.length]!
}

/** Register two new users with the lab's own code, and take what the two servers stored. */
export function stealRecords(exercise: Exercise): Theft {
  const balanced = { client: randomUser(), server: 'spake2-server' }
  const augmented = { client: randomUser(), server: 'spake2plus-server', salt: randomSalt() }
  const password = exercise === 'weak-password' ? listedPassword() : randomPassword()
  return {
    balanced: { ...balanced, w: deriveSpake2W(randomPassword(), balanced.client, balanced.server, randomSalt()) },
    augmented: {
      ...augmented,
      record: deriveSpake2PlusRecord(password, augmented.client, augmented.server, augmented.salt),
    },
  }
}

/** Run one login at each of the lab's two verifiers and state each win condition separately. */
export function evaluateLogins(answer: Answer, theft: Theft): LoginEvaluation {
  const { balanced, augmented } = theft
  const w = bytesToScalarMod(answer.secret)
  // The lab's point multiplication refuses the number 0, so 0 is a refused login.
  const spake2Accepts = w !== 0n && spake2ImpersonateWithStolenW(
    balanced.w, w, balanced.client, balanced.server, randomScalar(), randomScalar(),
  ).handshakeAccepted

  const { client, server, salt, record } = augmented
  const { w0, w1 } = deriveSpake2PlusHalves(answer.password, client, server, salt)
  const spake2PlusAccepts = spake2PlusImpersonateWithRecoveredHalves(
    record, w0, w1, CONTEXT, client, server, randomScalar(), randomScalar(),
  )
  return { spake2Accepts, spake2PlusAccepts, won: spake2Accepts && spake2PlusAccepts }
}

/** Say in plain words what each server decided, and how many guesses were tested. */
export function explainLogins(
  result: LoginEvaluation,
  answer: Answer,
  theft: Theft,
  exercise: Exercise,
  guesses: number,
): { readonly title: string; readonly detail: string } {
  const { spake2Accepts, spake2PlusAccepts } = result
  const title = spake2Accepts
    ? spake2PlusAccepts ? 'Both servers let you in' : 'Only the SPAKE2 server let you in'
    : spake2PlusAccepts ? 'Only the SPAKE2+ server let you in' : 'Both servers refused the login'

  const spake2 = spake2Accepts
    ? `SPAKE2: your 32 bytes logged in as ${theft.balanced.client}.`
    : `SPAKE2: your 32 bytes are not the secret value of ${theft.balanced.client}.`

  const user = theft.augmented.client
  const password = `“${answer.password}”`
  let spake2Plus = `SPAKE2+: ${password} is not on the list, so it is not the password of ${user}.`
  if (spake2PlusAccepts) spake2Plus = `SPAKE2+: the password ${password} logged in as ${user}.`
  else if (exercise === 'strong-password') spake2Plus = `SPAKE2+: ${password} is not the password of ${user}. That password is 20 random characters, so it is not on the list.`
  else if (WORDS.includes(answer.password)) spake2Plus = `SPAKE2+: ${password} is on the list, but it is not the password of ${user}.`

  const tested = guesses === 0
    ? 'You tested no guess.'
    : `You tested ${guesses} ${guesses === 1 ? 'guess' : 'guesses'} against the SPAKE2+ record.`
  return { title, detail: `${spake2} ${spake2Plus} ${tested}` }
}

/** Check the shape of a call to `oracle.pbkdf2(inputs)`. Every message says what to change. */
function readInputs(argument: unknown): readonly Uint8Array[] {
  if (!Array.isArray(argument)) {
    throw new Error('oracle.pbkdf2(inputs) needs a list of byte strings, for example oracle.pbkdf2([data]).')
  }
  if (argument.length === 0) throw new Error('oracle.pbkdf2(inputs) needs at least one byte string in the list.')
  argument.forEach((item: unknown, index) => {
    if (!(item instanceof Uint8Array)) {
      throw new Error(`oracle.pbkdf2(inputs): item ${index} must be bytes. Pack the password with password_input() first.`)
    }
    if (item.length < 1 || item.length > INPUT_LIMIT) {
      throw new Error(`oracle.pbkdf2(inputs): item ${index} must have 1 to ${INPUT_LIMIT} bytes, but it has ${item.length}.`)
    }
  })
  return argument as Uint8Array[]
}

/** PBKDF2 with the salt and the iteration count of the stolen SPAKE2+ record, away from the page's main thread. */
async function stretch(input: Uint8Array, salt: string): Promise<Uint8Array> {
  const key = await globalThis.crypto.subtle.importKey('raw', input.slice(), 'PBKDF2', false, ['deriveBits'])
  return new Uint8Array(await globalThis.crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: utf8(salt).slice(), iterations: DEMO_PBKDF2_ITERS },
    key,
    STRETCHED_LENGTH * 8,
  ))
}

function readAnswer(raw: unknown): Answer {
  if (!Array.isArray(raw) || raw.length !== 2) {
    throw new Error('recover(oracle) must return two values: the 32-byte secret of the SPAKE2 client, then the password of the SPAKE2+ user.')
  }
  const [secret, password] = raw as unknown[]
  if (!(secret instanceof Uint8Array)) {
    throw new Error('The first value that you return must be bytes: the 32-byte secret of the SPAKE2 client.')
  }
  if (secret.length !== SECRET_LENGTH) {
    throw new Error(`The first value that you return must have exactly ${SECRET_LENGTH} bytes, but it has ${secret.length}.`)
  }
  if (typeof password !== 'string') {
    throw new Error('The second value that you return must be text (str): the password of the SPAKE2+ user.')
  }
  if (password.length < 1 || password.length > PASSWORD_LIMIT || !/^[ -~]*$/.test(password)) {
    throw new Error(`The password that you return must have 1 to ${PASSWORD_LIMIT} characters: English letters, digits, punctuation or spaces.`)
  }
  return { secret, password }
}

export interface StolenRecordsOptions {
  /** Fixed records for tests. Real games always register new users. */
  readonly theft?: Theft
}

/** One fresh game for the browser Challenge. */
export function createStolenRecordsChallenge(
  exercise: Exercise,
  options: StolenRecordsOptions = {},
): StudentGame<Answer> {
  const theft = options.theft ?? stealRecords(exercise)
  const { balanced, augmented } = theft
  const info: WireValue = {
    words: [...WORDS],
    spake2: { client: balanced.client, server: balanced.server, w: scalarToBytes32(balanced.w) },
    spake2plus: {
      client: augmented.client,
      server: augmented.server,
      salt: augmented.salt,
      iterations: DEMO_PBKDF2_ITERS,
      w0: scalarToBytes32(augmented.record.w0),
      L: encodePoint(augmented.record.L),
    },
  }

  return createBudgetedGame<Answer>({
    budget: GUESS_LIMIT,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0)
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.')
          return info
        },
      },
      pbkdf2: {
        counted: true,
        cost: (argument: unknown): number => readInputs(argument).length,
        run: (argument: unknown): Promise<WireValue> =>
          Promise.all(readInputs(argument).map((input) => stretch(input, augmented.salt))),
      },
    },
    parseResult: readAnswer,
    judge(answer: Answer, log): KitJudgement {
      const guesses = log
        .filter((entry) => entry.method === 'pbkdf2')
        .reduce((total, entry) => total + (entry.input as unknown[]).length, 0)
      const result = evaluateLogins(answer, theft)
      return {
        won: result.won,
        ...explainLogins(result, answer, theft, exercise, guesses),
        record: {
          exercise,
          spake2_user: balanced.client,
          spake2_server_accepts: result.spake2Accepts,
          spake2plus_user: augmented.client,
          spake2plus_server_accepts: result.spake2PlusAccepts,
          returned_password: answer.password,
          guesses_tested: guesses,
        },
      }
    },
  })
}
