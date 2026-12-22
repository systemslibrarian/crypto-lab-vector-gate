import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import solution from '../python/solutions/altered_signature.py?raw';
import starter from '../python/starters/altered_signature.py?raw';
import {
  INFO_LIMIT,
  SIGN_LIMIT,
  SIGN_MESSAGE_LIMIT,
  createAlteredSignatureChallenge,
  type Answer,
} from './challenge/altered-signature';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function forge() { return { message: new Uint8Array(0), tag: new Uint8Array(64) }; }';

const API_HINT =
  `def forge(oracle) -> tuple[bytes, bytes]. oracle.info() returns a dictionary with "public_key" (32 bytes), "message" (bytes) and "signature" (64 bytes: R, then S with its lowest byte first). oracle.sign(message) signs bytes of your choice, at most ${SIGN_MESSAGE_LIMIT} of them, and returns their 64-byte signature. Return the message and your new signature: return message, signature.`;

/** These replace the lines of the shared quick reference that do not fit this lab. */
const RETURN_SHAPE =
  'In this lab, <code>forge(oracle)</code> returns two bytes values: <code>return message, signature</code>. The signature is 64 bytes: R (32 bytes) and then S (32 bytes), joined with <code>+</code>.';
const NUMBERS =
  'In a signature, the lowest byte of a number comes first: <code>int.from_bytes(signature[32:], "little")</code> reads S, and <code>S.to_bytes(32, "little")</code> writes it back as 32 bytes. Compare bytes with <code>==</code>, never <code>is</code>.';

export const alteredSignature: StudentExercise<Answer> = {
  id: 'vector-gate-altered-signature',
  label: 'Change the signature of a signed message',
  description:
    'You receive a public key, a message and its genuine signature. Make different 64 bytes that the verifier with the range rule off still accepts for the same message.',
  inputHint:
    'Return two bytes values: the signed message, unchanged, and your new signature of exactly 64 bytes. The first 32 bytes are R, a point. The last 32 bytes are S, a number with its lowest byte first.',
  apiHint: API_HINT,
  metric: {
    kind: 'forgery',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when the message is one that was signed in this game, your 64 bytes differ from every signature the game handed out, the verifier with the range rule off accepts them, and the verifier with the range rule on rejects the same bytes. The result is about this lab’s verifier. It says nothing about a signature library that checks the range rule.',
  },
  card: {
    construction:
      'Both verifiers are this lab’s own verifier, run two times. It checks the equation [S]B = R + [k]A, where [S]B means S times the point B. R and S are the two halves of the signature, A is the public key, B is the base point (a fixed point of Ed25519), and k is computed from R, A and the message with SHA-512. With the range rule on, it also requires S to be smaller than L = 2²⁵² + 27742317777372353535851937790883648493. With the range rule off, it skips that rule, as this page does when you switch off the second check.',
    game:
      'Every game makes a new key pair and a new payment message, and signs the message once. You receive the public key, the message and its signature. Return the same message with a different 64-byte signature that the verifier with the range rule off accepts.',
    budget: `You may call oracle.info() up to ${INFO_LIMIT} times and oracle.sign(message) up to ${SIGN_LIMIT} times in each game. Every signature that oracle.sign returns counts as handed out. You get one answer per game.`,
    predict:
      'Keep the message and R as they are. How many different values of S does the verifier with the range rule off accept, and how many does the verifier with the range rule on accept? Decide before you run anything.',
    notes: [
      'What you make is a changed signature for a message that was already signed. It is not a forgery on a new message: no new message gets a signature, and you never need the private key. This weakness is called signature malleability.',
      'This matters to a system that uses the signature bytes as the name of a payment: without the range rule, the same signed payment can arrive a second time under a new name.',
    ],
    links: [
      { href: 'https://doi.org/10.17487/RFC8032', label: 'RFC 8032, sections 5.1.7 and 8.4: the range rule, and what happens without it' },
      { href: 'https://doi.org/10.1007/978-3-030-64357-7_4', label: 'Taming the Many EdDSAs (2020): Ed25519 libraries that do not check signatures in the same way' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'Keep R, add L to S',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'L times the base point B is the zero point, so [S + L]B is the same point as [S]B. R, the key and the message do not change, so k does not change, and the equation [S]B = R + [k]A still holds. S + L is smaller than 2²⁵⁴, so it still fits in 32 bytes. The verifier with the range rule off accepts the new bytes. The verifier with the range rule on rejects them, because S + L is not smaller than L. S + 2L, S + 3L and so on up to S + 15L work in the same way, so 16 values of S pass with the range rule off, and only one passes with it on. With that rule on, nobody can change a valid signature into another valid one without the private key (RFC 8032, section 8.4).',
  },
  createGame: () => createAlteredSignatureChallenge(),
};

export function mountVectorGateChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [alteredSignature],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Change the signature of a signed message so that the verifier with the range rule off still accepts it.',
    intro:
      'The range rule is the second check on this page: S must be smaller than L. Exhibit 04 adds multiples of L to S for one fixed signature. Now you change a signature yourself in Python, with a new key and a new message in every game. The result is a second signature for a message that was already signed, not a forgery on a new message.',
    rules:
      'Every game makes a new key pair and a new payment message, and signs the message once. You win a game when four things are true: the message is one that was signed in this game, your 64 bytes differ from every signature that the game handed out, the verifier with the range rule off accepts them, and the verifier with the range rule on rejects the same bytes. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key and a new message. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows the calls that your program made and what the two verifiers decided in the last game. The exported file also holds the message and the signature that your program returned in that game.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Keep one message and one R. Write down how many different values of S the verifier with the range rule off accepts, and why there is a limit.',
        'Run the starter without changing it. It returns the signature it was given. Explain why that does not count.',
        'Make a program that calls oracle.sign two times with the same message and prints both signatures. Press "Step one". Are the two signatures the same? Explain why a system might then use the signature bytes as the name of a payment.',
        'Write your changed signature, run 10 games, and compare the measured success with your prediction.',
        'Explain in one sentence why the verifier with the range rule on rejects your bytes, and what that means for the system in step 3.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to steps 1, 3 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'vector-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'vector-gate-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.startsWith('Return shapes')) item.innerHTML = RETURN_SHAPE;
        else if (text.startsWith('Compare bytes')) item.innerHTML = NUMBERS;
      }
      // The printed text and the section around it share one name. Give the inner box its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
