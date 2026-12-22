/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/altered-signature.ts';
export const testFile = 'src/challenge/altered-signature.test.ts';

const contract = 'pins the limits and gives out the public key, the message and its signature';
const signs = 'signs as RFC 8032 section 7.1 and OpenSSL do';
const vectors = 'judges the computed answers and the published vectors as the fixture requires';
const fresh = 'is won in every fresh game by S + L, and never by S + 1 or by the signature it was given';
const newGame = 'makes a new key and a new message for every game';
const browser = 'keeps the private key inside the browser, and says what to do when the browser has no Ed25519';
const conditions = 'needs a signed message, new bytes, a yes with the range rule off and a no with it on, each on its own';
const counts = 'counts every message it signed and every signature it handed out';
const words = 'names the first thing that went wrong in plain words';
const returned = 'stops the game on a wrong return type or length';
const argument = 'stops the game on a wrong argument';
const calls = 'stops the game after too many calls';
const record = 'records the messages, the returned signature and both decisions';

const WIN = 'won: signedMessage && newSignature && rangeOffAccepts && rangeOnRejects,';

export const mutations = [
  // The win conditions, each removed or loosened on its own.
  { name: 'any message counts as signed', owner: conditions,
    before: 'const signedMessage = state.signedMessages.some((signed) => sameBytes(signed, message));',
    after: 'const signedMessage = true;' },
  { name: 'a handed-out signature counts as new', owner: conditions,
    before: 'const newSignature = !state.handedOut.some((given) => sameBytes(given, signature));',
    after: 'const newSignature = true;' },
  { name: 'the verifier "with the range rule off" has the rule on', owner: conditions,
    before: 'verify(state.publicKey, message, signature, false)', after: 'verify(state.publicKey, message, signature, true)' },
  { name: 'the verifier "with the range rule on" has the rule off', owner: conditions,
    before: 'verify(state.publicKey, message, signature, true)', after: 'verify(state.publicKey, message, signature, false)' },
  { name: 'the verifier with the rule off checks the first signed message, not the returned one', owner: conditions,
    before: 'verify(state.publicKey, message, signature, false)', after: 'verify(state.publicKey, state.signedMessages[0]!, signature, false)' },
  { name: 'the acceptance with the rule off is assumed', owner: conditions,
    before: 'const rangeOffAccepts = rangeOff.accepted;', after: 'const rangeOffAccepts = true;' },
  { name: 'the rejection with the rule on is assumed', owner: conditions,
    before: 'const rangeOnRejects = !rangeOn.accepted;', after: 'const rangeOnRejects = true;' },
  { name: 'the signed message is dropped from the win', owner: conditions,
    before: WIN, after: 'won: newSignature && rangeOffAccepts && rangeOnRejects,' },
  { name: 'new bytes are dropped from the win', owner: conditions,
    before: WIN, after: 'won: signedMessage && rangeOffAccepts && rangeOnRejects,' },
  { name: 'the acceptance with the rule off is dropped from the win', owner: conditions,
    before: WIN, after: 'won: signedMessage && newSignature && rangeOnRejects,' },
  { name: 'the rejection with the rule on is dropped from the win', owner: conditions,
    before: WIN, after: 'won: signedMessage && newSignature && rangeOffAccepts,' },
  { name: 'bytes are compared by length only', owner: conditions,
    before: 'a.length === b.length && a.every((byte, index) => byte === b[index])', after: 'a.length === b.length' },
  { name: 'a prefix counts as the same bytes', owner: conditions,
    before: 'a.length === b.length && a.every((byte, index) => byte === b[index])', after: 'a.every((byte, index) => byte === b[index])' },
  { name: 'the game does not use the decision', owner: fresh,
    before: 'won: result.won,', after: 'won: true,' },

  // What is new in every game.
  { name: 'every game has the same key', owner: newGame,
    before: 'const signer = options.signer ?? await newSigner();',
    after: 'const signer = options.signer ?? await ((globalThis as unknown as { fixed?: Promise<Signer> }).fixed ??= newSigner());' },
  { name: 'the private key can be exported', owner: browser,
    before: "generateKey({ name: 'Ed25519' }, false,", after: "generateKey({ name: 'Ed25519' }, true," },
  { name: 'a browser without Ed25519 is not named', owner: browser,
    before: "throw new Error('This browser cannot make Ed25519 keys.", after: "throw new Error('Something went wrong." },
  { name: 'a payment of 0 coins', owner: newGame,
    before: 'const amount = 1 + random[0] + 256 * random[1];', after: 'const amount = random[0] + 256 * random[1];' },
  { name: 'the amount in the message is always the same', owner: newGame,
    before: 'const amount = 1 + random[0] + 256 * random[1];', after: 'const amount = 25;' },
  { name: 'the amount uses one random byte only', owner: newGame,
    before: 'const amount = 1 + random[0] + 256 * random[1];', after: 'const amount = 1 + random[0];' },
  { name: 'the user in the message is always the same', owner: newGame,
    before: 'hexString(random.subarray(2))', after: "'0a1b2c3d'" },

  // What info() gives out, and how it is asked.
  { name: 'info() gives out another key', owner: contract,
    before: 'public_key: signer.publicKey.slice(),', after: 'public_key: new Uint8Array(32),' },
  { name: 'info() gives out another message', owner: contract,
    before: 'message: message.slice(),', after: 'message: freshMessage(),' },
  { name: 'info() gives out a fourth value', owner: contract,
    before: 'signature: signature.slice() }', after: 'signature: signature.slice(), signed: signedMessages[0]! }' },
  { name: 'the signature in info() is for another message', owner: contract,
    before: 'const signature = await signer.sign(message);', after: 'const signature = await signer.sign(freshMessage());' },
  { name: 'info() accepts any argument', owner: argument,
    before: 'if (!Array.isArray(argument) || argument.length > 0) {', after: 'if (false) {' },
  { name: 'info() accepts a list with something in it', owner: argument,
    before: 'if (!Array.isArray(argument) || argument.length > 0) {', after: 'if (!Array.isArray(argument)) {' },

  // The signing oracle.
  { name: 'sign() signs the message from info()', owner: signs,
    before: 'const signed = await signer.sign(chosen);', after: 'const signed = await signer.sign(message);' },
  { name: 'the message from info() does not count as signed', owner: fresh,
    before: 'const signedMessages: Uint8Array[] = [message];', after: 'const signedMessages: Uint8Array[] = [];' },
  { name: 'the signature from info() does not count as handed out', owner: fresh,
    before: 'const handedOut: Uint8Array[] = [signature];', after: 'const handedOut: Uint8Array[] = [];' },
  { name: 'a message signed by sign() does not count as signed', owner: counts,
    before: 'signedMessages.push(chosen);', after: '' },
  { name: 'a signature from sign() does not count as handed out', owner: counts,
    before: 'handedOut.push(signed);', after: '' },
  { name: 'sign() accepts a longer message', owner: argument,
    before: 'raw.length > SIGN_MESSAGE_LIMIT) {', after: 'raw.length > SIGN_MESSAGE_LIMIT + 1) {' },
  { name: 'sign() accepts text and numbers', owner: argument,
    before: 'if (!(raw instanceof Uint8Array) || raw.length > SIGN_MESSAGE_LIMIT) {', after: 'if ((raw as Uint8Array).length > SIGN_MESSAGE_LIMIT) {' },

  // The limits.
  { name: 'more info() calls', owner: contract,
    before: 'export const INFO_LIMIT = 8;', after: 'export const INFO_LIMIT = 9;' },
  { name: 'more sign() calls', owner: contract,
    before: 'export const SIGN_LIMIT = 3;', after: 'export const SIGN_LIMIT = 4;' },
  { name: 'longer messages for sign()', owner: contract,
    before: 'export const SIGN_MESSAGE_LIMIT = 256;', after: 'export const SIGN_MESSAGE_LIMIT = 257;' },
  { name: 'the info() limit is not connected', owner: calls,
    before: 'publicLimit: INFO_LIMIT,', after: 'publicLimit: 1000,' },
  { name: 'the sign() limit is not connected', owner: calls,
    before: 'budget: SIGN_LIMIT,', after: 'budget: 1000,' },
  { name: 'sign() is free', owner: calls,
    before: 'counted: true,', after: 'counted: false,' },
  { name: 'info() uses the budget', owner: calls,
    before: 'counted: false,', after: 'counted: true,' },

  // How the answer is read.
  { name: 'a signature needs 63 bytes', owner: contract,
    before: 'export const SIGNATURE_LENGTH = 64;', after: 'export const SIGNATURE_LENGTH = 63;' },
  { name: 'a signature of another length is read', owner: returned,
    before: 'if (tag.length !== SIGNATURE_LENGTH) {', after: 'if (tag.length > SIGNATURE_LENGTH) {' },
  { name: 'an answer with a third value is read', owner: returned,
    before: 'if (keys.length !== 2 || !(message', after: 'if (!(message' },
  { name: 'a message that is not bytes is read', owner: returned,
    before: '!(message instanceof Uint8Array) || !(tag', after: '!(tag' },
  { name: 'the message and the signature are swapped', owner: returned,
    before: 'return { message, signature: tag };', after: 'return { message: tag, signature: message };' },

  // What the student reads after a game.
  { name: 'a message that was never signed is not named', owner: words,
    before: 'if (!result.signedMessage) {', after: 'if (false) {' },
  { name: 'a handed-out signature is not named', owner: words,
    before: 'if (!result.newSignature) {', after: 'if (false) {' },
  { name: 'the rejection with the rule off is not named', owner: words,
    before: 'if (!result.rangeOffAccepts) {', after: 'if (false) {' },
  { name: 'the acceptance with the rule on is not named', owner: words,
    before: 'if (!result.rangeOnRejects) {', after: 'if (false) {' },
  { name: 'an R that is not a point is not named', owner: words,
    before: "if (result.stage === 'R')", after: 'if (false)' },
  { name: 'a missing SHA-512 is not named', owner: words,
    before: "if (result.stage === 'hash')", after: 'if (false)' },
  { name: 'an early stop is called an equation failure', owner: words,
    before: "if (result.stage !== 'decision')", after: 'if (false)' },

  // The record in the exported file.
  { name: 'the record shows the wrong decision with the rule off', owner: record,
    before: "result.rangeOffAccepts ? 'accept' : 'reject'", after: "result.rangeOffAccepts ? 'reject' : 'accept'" },
  { name: 'the record shows the wrong decision with the rule on', owner: record,
    before: "result.rangeOnRejects ? 'reject' : 'accept'", after: "result.rangeOnRejects ? 'accept' : 'reject'" },
  { name: 'the record shows the message from info() as the returned one', owner: record,
    before: 'returned_message: hexString(answer.message),', after: 'returned_message: hexString(message),' },
  { name: 'the record is wrong about the signed message', owner: record,
    before: 'message_was_signed: result.signedMessage,', after: 'message_was_signed: true,' },
  { name: 'the record is wrong about new bytes', owner: record,
    before: 'signature_is_new: result.newSignature,', after: 'signature_is_new: true,' },
  { name: 'the record gives the reason of the other verifier', owner: record,
    before: 'range_rule_on_reason: result.rangeOn.reason,', after: 'range_rule_on_reason: result.rangeOff.reason,' },
];
