import 'crypto-lab-hidden-bit/experiments/style.css'
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments'

import strongSolution from '../python/solutions/strong_password.py?raw'
import weakSolution from '../python/solutions/weak_password.py?raw'
import strongStarter from '../python/starters/strong_password.py?raw'
import weakStarter from '../python/starters/weak_password.py?raw'
import {
  GUESS_LIMIT,
  INFO_LIMIT,
  WORDS,
  createStolenRecordsChallenge,
  type Answer,
} from './challenge/stolen-records.ts'
import { DEMO_PBKDF2_ITERS } from './spake/password.ts'

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return ""; }'

const ITERATIONS = DEMO_PBKDF2_ITERS.toLocaleString('en-US')

const INPUT_HINT =
  'Return two values. The first is the secret value of the SPAKE2 client, as 32 bytes. The second is the password of the SPAKE2+ user, as text (str).'

const API_HINT = `def recover(oracle) -> tuple[bytes, str]. oracle.info() returns a dictionary with "words", "spake2" and "spake2plus". The SPAKE2 record has "client", "server" and "w". The SPAKE2+ record has "client", "server", "salt", "iterations", "w0" and "L". oracle.pbkdf2(inputs) takes a list of byte strings and returns a list with 80 bytes for each of them. It uses the salt and the ${ITERATIONS} iterations of the SPAKE2+ record. Every byte string in the list counts as one guess.`

const BUDGET = `You may test ${GUESS_LIMIT} guesses in one game, which is twice the list. This limit only keeps the page fast: a thief works on their own computer and has no limit. oracle.info() is free, up to ${INFO_LIMIT} calls. You get one answer per game.`

const NOTES = [
  'Numbers such as w and w0 are written as 32 bytes, with the most significant byte first.',
  'How the SPAKE2+ client gets w0 and w1: pack the password, the client name and the server name, and give them to PBKDF2. Read the first 40 of the 80 output bytes as one number, again with the most significant byte first, and reduce it modulo the group order, which is the number of points in the P-256 group. This is w0. The last 40 bytes give w1 in the same way.',
]
const PACKING_NOTE = 'The program that you start with already has a function, password_input(), that packs the three texts.'

const RFC_9382 = {
  href: 'https://doi.org/10.17487/RFC9382',
  label: 'RFC 9382, section 7: what a SPAKE2 server has to store',
}
const RFC_9383_RECORD = {
  href: 'https://doi.org/10.17487/RFC9383',
  label: 'RFC 9383, section 1: what a stolen SPAKE2+ record is worth, and section 3.2: how the record is made',
}

export const weakPassword: StudentExercise<Answer> = {
  id: 'spake-weak-password',
  label: 'Log in with both stolen records',
  description:
    'One server used SPAKE2 and the other used SPAKE2+. Both records were stolen. Log in as both users.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: {
    kind: 'recovery',
    explanation: `Success is the share of fresh games you won. A game counts as won only when both servers let you in. A program that finds the SPAKE2 secret but only guesses one word of the list wins 1 game out of ${WORDS.length} on average, which is about 2%. The result is about this lab’s two servers and its list of ${WORDS.length} passwords. It does not say how safe a real password is.`,
  },
  card: {
    construction: `The lab’s own registration code for SPAKE2 and SPAKE2+. The SPAKE2 server stores the number w. The SPAKE2+ server stores the number w0 and the point L = w1·P, where P is a fixed public point of the curve P-256. The numbers w, w0 and w1 are made from the password with PBKDF2 and ${ITERATIONS} iterations. PBKDF2 is a function that makes every guess slower.`,
    game: `You receive the records of two different users, and a list of ${WORDS.length} common passwords. The SPAKE2 user has a password of 20 random characters. The SPAKE2+ user has a password from the list. Return the secret value of the SPAKE2 client and the password of the SPAKE2+ user.`,
    budget: BUDGET,
    predict: 'Before you run anything, write down how many guesses you need for each of the two logins.',
    notes: [...NOTES, PACKING_NOTE],
    links: [RFC_9382, RFC_9383_RECORD],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: weakStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: weakSolution,
    title: 'Use w as it is, and search for the other password',
    prediction: `Every fresh game is won: 100% success, with no guess for SPAKE2 and at most ${WORDS.length} guesses for SPAKE2+.`,
    explanation:
      'The SPAKE2 server stores w, and w is also the only secret that the client uses. So the thief logs in with the stolen value. The password is long and random, but nobody needs it. The SPAKE2+ server stores w0 and L. The client also needs w1, and the record does not contain w1. So the thief must find the password. Every guess gives a value for w0, and only the right guess gives the stolen w0. With the password, the thief can make w1 and log in like the real client. SPAKE2+ does not make a stolen record harmless. It forces the thief to search, and the search works only when the password is on the thief’s list.',
  },
  createGame: () => createStolenRecordsChallenge('weak-password'),
}

export const strongPassword: StudentExercise<Answer> = {
  id: 'spake-strong-password',
  label: 'Try it when no password is on the list',
  description:
    'The same theft, but now both users have 20 random characters as their password. Run your program from the first exercise again. This is a control experiment: even a correct program does not win here, and you find out why.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: {
    kind: 'recovery',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when both servers let you in. Look at the text about the last game as well: it says which of the two servers let you in.',
  },
  card: {
    construction: `The same two servers, the same two kinds of record and the same list of ${WORDS.length} passwords. Only the password of the SPAKE2+ user is different.`,
    game: 'Both users have a password of 20 random characters, so neither password is on the list. Return the same two values as in the first exercise. When your search finds no password, return any short text, for example "not found".',
    budget: BUDGET,
    predict: 'Before you run anything, decide which of the two logins still works, and why.',
    notes: NOTES,
    links: [RFC_9382, RFC_9383_RECORD],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: strongStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: strongSolution,
    title: 'The same program wins one login and loses the other',
    prediction: 'No game is won: 0% success. The SPAKE2 server lets you in every time, and the SPAKE2+ server never does.',
    explanation:
      'The program is the one from the first exercise. The stolen w still logs in, because it does not matter how strong the password behind w is. The search tests every word on the list, but no word gives the stolen w0. Without the password there is no w1, so the SPAKE2+ server refuses the login. A longer list does not help much: there are far too many passwords of 20 random characters to try them all. So a strong password protects a stolen SPAKE2+ record against this attack, but it does not protect a stolen SPAKE2 record.',
  },
  createGame: () => createStolenRecordsChallenge('strong-password'),
}

const QUICK_REFERENCE =
  'Keep the name <code>recover</code> and its parameter <code>oracle</code>. End your program with <code>return secret, password</code>: first 32 bytes, then text (<code>str</code>).'

export function mountSpakeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace')
  return mountStudentWorkspace(panel, {
    exercises: [weakPassword, strongPassword],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Use two stolen server records to log in as two users, and count the guesses that each login needs.',
    intro:
      'In “The bad day” above, you steal one SPAKE2 record and one SPAKE2+ record, and the page attacks them for you. Now you write this attack yourself in Python. Your program receives the stolen records of two users and a list of common passwords. It must log in as both users. The two records do not give a thief the same thing, and here you measure the difference.',
    rules:
      'Every game registers two new users with new names, new salts and new passwords. You win a game when both are true: the SPAKE2 server lets you in with the 32 bytes that you returned, and the SPAKE2+ server lets you in with the password that you returned. The lab’s own servers run both logins. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with two new users. Your Python and the lab’s servers both run inside this page. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received, what it asked, and which of the two servers let you in.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'In “The bad day”, steal both databases with the weak password, and then with the strong one. Write down which login needed guesses.',
        'Write a program that finds the secret value of the SPAKE2 client and returns any text as the password. Run it, and explain the text about the last game.',
        'Add the search for the SPAKE2+ password. Calculate how many guesses it needs on average when it tests one word after the other and stops at the right one.',
        'Search only the first 32 words of the list. Predict the success rate, run 20 games and compare.',
        'Run your finished program in the second exercise. Say which of the two stolen records a strong password protects, and explain why.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises and your answers to the last three steps.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'spake-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'spake-gate-challenge.json',
    onMount: (mounted) => {
      const downloadLinks = mounted.querySelectorAll('#student-python-kit a, #student-python-fallback a')
      if (downloadLinks.length > 0) {
        const notice = document.createElement('p')
        notice.id = 'student-native-kit-notice'
        notice.className = 'scope-note'
        notice.textContent = 'Native Python kit: Run only your own or trusted Python files. The kit runs them with your local account’s permissions.'
        const downloadGroup = mounted.querySelector('#student-python-kit')
        downloadGroup?.before(notice)
        downloadLinks.forEach(link => {
          const descriptions = link.getAttribute('aria-describedby')?.split(/\s+/).filter(Boolean) ?? []
          link.setAttribute('aria-describedby', [...descriptions, notice.id].join(' '))
        })
      }
      // The shared quick reference says that recover() returns bytes. In this lab it returns two values.
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? ''
        if (text.includes('returns bytes')) item.innerHTML = QUICK_REFERENCE
        else if (text.includes('byte format on the card')) item.remove()
      }
    },
  })
}
