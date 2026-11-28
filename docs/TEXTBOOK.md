# Textbook: The Cryptography Behind the Messenger

This is the course material the project depends on, and nothing else. The source
of truth is Katz and Lindell, *Introduction to Modern Cryptography*, 3rd edition
("KL"). Section, definition and theorem numbers refer to that edition.

Probability and algebra steps are cited by rule label, for example "LTP (B4)" or
"Sim (G6)". Every label used here is stated in the Appendix.

The chapters follow the stages of the demo (see `PLAN.md` and `PROTOCOL.md`).
Chapter 1 is stage 0: no cryptography and no assumed background, only how Eve
gets onto the network path and what she can then do. Each later stage chapter
answers three questions: what does the adversary get to do, what does the
definition promise, and what does it not promise. The last question is where
each of Eve's attacks comes from.

Sigma protocols, Fiat-Shamir, Schnorr signatures and certificates are outside
this document, because the project does not use them.

## Contents

1. Stage 0: no protection, and how Eve gets in
2. The setting
3. Stage 1a: encryption and what CPA security leaves out
4. Stage 1b: message authentication and authenticated encryption
5. Stage 1c: sessions
6. Stage 2: key exchange
7. Stage 3: signatures and authenticated key exchange
8. Summary: which result backs which stage
9. Appendix: rules

---

## 1. Stage 0: no protection, and how Eve gets in

This chapter uses no cryptography and assumes no background in networking or
security. It shows what happens when two programs exchange messages with no
protection at all, and how a third machine on the same network inserts itself
into the conversation. Every step described here is one the demo performs.

The point of the chapter is its conclusion: once Eve is on the path, she
controls the conversation completely, and getting on the path takes no secret
and no luck. Everything after this chapter is a response to that fact.

Networking facts are cited to the standards that define them (RFCs, published
by the Internet Engineering Task Force). Where the behaviour is specific to
Linux, the text says so.

### 1.1 Messages are bytes

A chat message is text. A network carries **bytes**: numbers from 0 to 255,
conventionally written as two hexadecimal digits (`00` to `ff`). Text is turned
into bytes by an **encoding**; this project uses UTF-8, in which each ordinary
English character is one byte. The message

```
pay bob 100 usd
```

is the 15 bytes

```
70 61 79 20 62 6f 62 20 31 30 30 20 75 73 64
p  a  y     b  o  b     1  0  0     u  s  d
```

The connection between Alice and Bob delivers a continuous stream of bytes
with no built-in notion of where one message ends and the next begins (§1.2).
So each message is sent as a **frame**: a 4-byte **length**, then that many bytes
of **body** (`PROTOCOL.md`, "Conventions"). At stage 0 the body is the text
itself:

```
00 00 00 0f | 70 61 79 20 62 6f 62 20 31 30 30 20 75 73 64
length = 15 | body
```

The receiver reads 4 bytes, learns that 15 more follow, reads them, and displays
the text. There is nothing else in the frame. Anyone who obtains these 19 bytes
can read the message, and anyone who can change them changes what Bob reads.

### 1.2 How the bytes travel

Getting bytes from one program to another is split into **layers**. Each layer
solves one problem and hands its data to the layer below, which wraps it in a
header of its own. This wrapping is called **encapsulation**. The receiver
unwraps in the opposite order.

| Layer | Problem it solves | How it names the endpoints | Standard |
|---|---|---|---|
| Application | what the bytes mean (our frames) | (none of its own) | `PROTOCOL.md` |
| TCP | a reliable, ordered byte stream between two programs | IP address and **port** (a number naming one program on a machine) | RFC 9293 |
| IP | delivery between machines, possibly across many networks | **IP address**, e.g. `10.0.0.2` | RFC 791 |
| Ethernet | delivery between machines on one local network | **MAC address**, e.g. `02:00:00:00:00:02` | IEEE 802.3 |

So when Alice sends a frame to Bob, the frame becomes the payload of a TCP
segment addressed to port 9000, which becomes the payload of an IP packet
addressed to `10.0.0.2`, which becomes the payload of an Ethernet frame
addressed to Bob's MAC address. (The word "frame" is used for both our
application frames and Ethernet frames; the context always says which.)

Two kinds of address are needed because they do different jobs. An IP address
says *which machine*, anywhere. A MAC address says *which network card on this
wire*, and it is what the local network hardware actually reads.

**The demo's network.** The demo builds three separate machines inside one
computer, using Linux **network namespaces**: each namespace has its own
network cards, addresses and routing, and behaves as an independent computer on
the network. The three are joined by a **bridge**, a virtual Ethernet switch,
with no connection to any real network (`scripts/netns_up.sh`).

| Machine | IP address | MAC address |
|---|---|---|
| Alice | `10.0.0.1` | `02:00:00:00:00:01` |
| Bob | `10.0.0.2` | `02:00:00:00:00:02` |
| Eve | `10.0.0.3` | `02:00:00:00:00:03` |

The MAC addresses are chosen to be easy to read. Real ones are assigned by the
card's manufacturer.

**What a switch does.** A switch learns which of its ports each MAC address is
reachable through, and forwards each Ethernet frame only out of the port where
its destination MAC lives. A frame from Alice addressed to Bob's MAC therefore
goes to Bob and **not** to Eve. Being on the same network is not enough to see
other people's traffic. Eve has to arrange for the traffic to be addressed to
her.

### 1.3 ARP: finding the MAC address for an IP address

Alice's program knows Bob's IP address, because that is what she typed. To put
the packet on the wire she also needs Bob's MAC address. She finds it with the
**Address Resolution Protocol** (ARP, RFC 826):

1. Alice broadcasts a **request** to every machine on the network: "who has `10.0.0.2`? Tell `10.0.0.1`."
2. Bob, who owns that address, sends a **reply**: "`10.0.0.2` is at `02:00:00:00:00:02`."
3. Alice stores the answer in her **ARP cache** (Linux calls it the *neighbour table*) and uses it for every later frame to Bob, until the entry expires.

The command `ip neigh` shows the cache. Before any attack, Alice's reads:

```
10.0.0.2 dev eth0 lladdr 02:00:00:00:00:02 REACHABLE
```

An ARP message is 28 bytes, carried directly inside an Ethernet frame:

| Field | Bytes | Meaning |
|---|---|---|
| hardware type | 2 | `1` = Ethernet |
| protocol type | 2 | `0x0800` = IPv4 |
| hardware length | 1 | `6` (a MAC address is 6 bytes) |
| protocol length | 1 | `4` (an IPv4 address is 4 bytes) |
| operation | 2 | `1` = request, `2` = reply |
| sender MAC | 6 | the MAC of the machine the message claims to be from |
| sender IP | 4 | that machine's IP address |
| target MAC | 6 | the MAC being asked about (zero in a request) |
| target IP | 4 | the IP being asked about, or the one being answered |

**ARP has no authentication.** Nothing in the message proves that the sender
fields are true, and the receiver has no way to check them. Any machine on the
network can send an ARP message claiming any IP address at any MAC address. The
receiver records the claim.

How a receiver treats unrequested ARP messages depends on the operating system.
On the Linux kernels used for this project, a received ARP **request** makes the
receiver record the request's sender IP and MAC, creating or overwriting the
entry. An unrequested **reply** for an address already in the cache was ignored.
The demo's spoofer therefore sends both kinds (`arp.py`, module docstring).

### 1.4 Attack: ARP spoofing

**Setting.** Eve is a third machine on the same local network. She knows Alice's
and Bob's IP addresses, which are not secret. She holds no key, no password and
no special access to either machine. She needs administrator rights only on her
own machine, to send hand-built Ethernet frames.

**Attack** (`messenger spoof`, in `arp.py`).

1. **Learn the real MAC addresses.** Eve sends an ordinary ARP request for `10.0.0.1` and one for `10.0.0.2`, and notes the replies.
2. **Poison both caches.** She sends Alice an ARP message whose sender fields say "`10.0.0.2` is at `02:00:00:00:00:03`", her own MAC, and sends Bob one saying "`10.0.0.1` is at `02:00:00:00:00:03`".
3. **Keep it up.** She repeats step 2 every second, so that a genuine reply from Bob, or the entry expiring, cannot undo it for long.
4. **Clean up.** When she stops, she sends the correct pairings several times, so both caches return to normal and no trace is left in them.

**Result.** During the attack Alice's cache reads

```
10.0.0.2 dev eth0 lladdr 02:00:00:00:00:03 REACHABLE
```

Alice still sends to the IP address `10.0.0.2`, exactly as before, but every
Ethernet frame carrying it is now addressed to Eve's MAC, and the switch
faithfully delivers it to Eve. The same holds for Bob's frames to Alice. Neither
program is told anything; only one line in each cache has changed, and nothing
in normal use displays it.

**Success probability.** $1$. There is nothing to guess. The attack works
against any machine that accepts unauthenticated ARP messages, which is the
default behaviour on ordinary networks.

### 1.5 Taking over the connection

ARP spoofing makes the packets arrive at Eve's machine, but they are still
addressed, at the IP layer, to Bob. Four settings on Eve's own machine turn
"packets arrive here" into "Eve's program holds the conversation"
(`scripts/netns_up.sh`, `scripts/eve_intercept.sh`):

| Setting | What it does | Why Eve needs it |
|---|---|---|
| IP forwarding on | packets addressed to other machines are passed on, not dropped | traffic Eve is not targeting keeps flowing, so nothing visibly breaks |
| ICMP redirects off | the kernel does not send "you can reach that machine directly" notices | otherwise Eve's own kernel would tell Alice to bypass her |
| `REDIRECT` rule | TCP packets to port 9000 are handed to Eve's program on port 9001 instead of being forwarded | Alice's connection request reaches Eve's program, not Bob |
| `SNAT` rule | Eve's own connection to Bob is rewritten to carry Alice's address `10.0.0.1` as its source | Bob sees a connection from Alice |

Eve's program then:

1. **accepts** Alice's connection. Alice's machine completes the connection believing it is talking to `10.0.0.2`, because the replies carry that address;
2. **asks her kernel where Alice was really going** (the `SO_ORIGINAL_DST` socket option, `transparent.py`) and gets `10.0.0.2:9000`;
3. **opens her own connection** to Bob at that address. The `SNAT` rule makes it appear to come from `10.0.0.1`. Bob's replies go to `10.0.0.1`, which his poisoned cache maps to Eve's MAC, and Eve's kernel hands them back to her program.

There are now two separate connections, and every byte between Alice and Bob
passes through Eve's program:

```
  Alice  <--- connection 1 --->  Eve  <--- connection 2 --->  Bob
  thinks she is talking to Bob        thinks he is talking to Alice
```

The demo's logs show both deceptions. Bob prints `connection from 10.0.0.1`,
Alice's address, although Alice never connected to him. Eve prints
`intercepted alice's connection to 10.0.0.2:9000`.

The simpler localhost mode of the demo skips ARP spoofing and points Alice at
Eve's port directly. It models the result of this section without performing
it; everything from §1.6 on is identical in both modes.

### 1.6 What Eve can do from the middle

Eve's program reads each frame using the same framing code as Alice and Bob,
since the format is public, and decides what to send on (`eve.py`). At stage 0
the body is the plain text, so nothing stands in her way:

| Eve can | Example | What Alice or Bob notices |
|---|---|---|
| read | log every message | nothing |
| modify | turn `pay bob 100 usd` into `pay eve 900 usd` | nothing; the frame is well formed |
| drop | discard a message | Bob never knew it was sent |
| replay | deliver an old message again | Bob sees it twice and assumes Alice sent it twice |
| reorder | deliver messages out of order | nothing |
| inject | send a message Alice never wrote | nothing |
| impersonate | answer Alice herself, with Bob absent | nothing |

**The demo's attack** (`messenger eve --mode tamper --replace bob eve --replace 100 900`).
Alice types `pay bob 100 usd`. Eve's console shows

```
[alice -> bob] 15 bytes: 'pay bob 100 usd'
[alice -> bob] EVE REWROTE 'pay bob 100 usd' -> 'pay eve 900 usd'
```

and Bob's shows

```
bob: connection from 10.0.0.1
alice> pay eve 900 usd
```

with no warning anywhere. From Bob's side, this is indistinguishable from Alice
having typed `pay eve 900 usd`. Success probability $1$, at a cost of a few
dozen lines of code.

**Checksums are not protection.** TCP and IP carry checksums, and a beginner may
expect them to catch the change. They are designed to detect accidental
corruption on the wire, and anyone can compute them. Here the rewritten bytes
are sent by Eve's own kernel, on her own connection to Bob, so Bob's checksums
are correct by construction. Nothing at any layer below the application checks
*who* produced the bytes.

### 1.7 What must be done

The lesson of this chapter is that **the network belongs to the adversary**.
KL §1.2 opens the subject with this setting: parties communicating over a
channel that an eavesdropper can monitor completely. This chapter shows that the
assumption is not pessimism. Anyone who can place a machine on the local network
gets the position in seconds, and the path between two real computers crosses
many machines and networks that neither party controls.

Securing every link is not an option. ARP can be hardened on one network that
one administrator controls, but the parties cannot do that for every network
their bytes cross. The protection must therefore travel **inside the messages**,
so that it holds however the bytes are delivered and whoever delivers them.

Two rules frame everything that follows.

- **Kerckhoffs' principle (KL §1.2).** Eve knows the protocol and every line of the code; in this project it is public in the repository. Security may rest only on keys being secret.
- **Eve is active.** She does not only read (a *passive* adversary); she modifies, drops, replays, reorders and injects (an *active* adversary). A defence that stops only reading leaves most of §1.6 in place.

Read against the table in §1.6, the protection needs several distinct
properties, and each later stage supplies one:

| Property | Means | Stops | Stage |
|---|---|---|---|
| confidentiality | Eve cannot read the messages | read | 1a |
| integrity | Eve cannot change a message undetected | modify, inject | 1b |
| freshness and order | each message is accepted once, in order, from the right direction | replay, reorder, drop (detected) | 1c |
| key agreement | the parties can obtain a shared secret over the network itself | the need to meet in advance | 2 |
| authenticity | each party knows whom it shares that secret with | impersonate, man in the middle | 3 |

Each property needs a precise definition before it can be achieved, because an
informal goal cannot be proved, or even tested against an attack. The next
chapter sets up how such definitions are written. The chapters after it build
the properties in the order above. Each one fixes the previous stage's break,
then shows the next attack the new stage still allows.

---

## 2. The setting

### 2.1 The adversary

Alice and Bob exchange messages over a network that Eve controls. Two kinds of
adversary matter throughout:

- A **passive** adversary (an eavesdropper) reads everything and changes nothing.
- An **active** adversary can also modify, drop, replay, reorder and inject messages.

Eve is always assumed to know the protocol and every algorithm in it. Only keys
are secret (Kerckhoffs' principle, KL §1.2).

### 2.2 What a security definition is

KL §1.4 requires three things: a precise definition, a clearly stated assumption,
and a proof. A definition is an **experiment** (a game between a challenger and an
adversary $\mathcal{A}$) plus a bound on the probability that $\mathcal{A}$ wins.

Every computational definition in this document has the same quantifier order:

> for every probabilistic polynomial-time (PPT) adversary $\mathcal{A}$, there
> exists a negligible function $\mathsf{negl}$, such that for all $n$, the bound holds.

The negligible function may depend on $\mathcal{A}$. The security parameter $n$ is
the key length. "Negligible" is defined in F1.

Games come in two shapes.

| Shape | Adversary's task | Baseline | Secure means |
|---|---|---|---|
| Bit-guessing | output $b'$ equal to a hidden uniform bit $b$ | $\tfrac12$ (blind guess) | $\Pr[b' = b] \le \tfrac12 + \mathsf{negl}(n)$ |
| Compute | output an object that passes a check | $0$ | $\Pr[\text{win}] \le \mathsf{negl}(n)$ |

For bit-guessing games the winning probability and the distinguishing gap are
the same information (G1, G2):

$$
\Pr[b' = b] = \tfrac12 + \tfrac12\Bigl(\Pr[b' = 1 \mid b = 1] - \Pr[b' = 1 \mid b = 0]\Bigr).
$$

### 2.3 Proofs by reduction

Nothing here is proved secure unconditionally. A proof by reduction (KL §3.3.2)
takes any adversary $\mathcal{A}$ against the scheme and builds an adversary
$\mathcal{A}'$ against an assumed-hard problem, which runs $\mathcal{A}$ as a
subroutine. Two things must be checked every time:

1. **Faithful simulation (Sim, G6).** The view $\mathcal{A}'$ gives $\mathcal{A}$ is
   distributed exactly as in the real experiment.
2. **Bookkeeping.** If $\mathcal{A}$ wins with probability $\varepsilon$, then
   $\mathcal{A}'$ wins with probability at least $\varepsilon / \mathrm{poly}(n)$.
   A non-negligible function divided by a polynomial is still non-negligible (F3).

The conclusion always reads: if the problem is hard, the scheme is secure (G10).

### 2.4 What "primitive" means

KL uses "primitive" for a low-level building block with its own security
definition: pseudorandom generators, pseudorandom functions and permutations
(block ciphers), and hash functions (KL Ch. 3, Ch. 7). Encryption schemes, MACs,
signatures and key exchange are **constructions** built on them, or on a hardness
assumption such as RSA or DDH. The project takes primitives from a library and
builds the constructions itself.

---

## 3. Stage 1a: encryption and what CPA security leaves out

### 3.1 Block ciphers

A keyed function $F : \{0,1\}^n \times \{0,1\}^\ell \to \{0,1\}^\ell$ is written
$F_k(x)$. It is a **keyed permutation** if every $F_k$ is a bijection and both
$F_k$ and $F_k^{-1}$ are efficiently computable given $k$.

**Pseudorandom permutation (KL §3.5.1).** $F$ is a PRP iff for every PPT
distinguisher $D$ there exists a negligible $\mathsf{negl}$ such that for all $n$:

$$
\Bigl|\Pr\bigl[D^{F_k(\cdot)}(1^n) = 1\bigr] - \Pr\bigl[D^{f(\cdot)}(1^n) = 1\bigr]\Bigr| \le \mathsf{negl}(n),
$$

where $k$ is uniform and $f$ is a uniform permutation of $\{0,1\}^\ell$. $D$ has
oracle access only and never sees $k$. A **strong** PRP gives $D$ the inverse
oracle as well. This is the distinguishing form (G4).

A **block cipher** is a practical keyed permutation that is assumed to be a
strong PRP. We use AES with a 256-bit key and block length $\ell = 128$ bits
(KL §7.2.5). The guarantee holds only while $k$ is uniform and hidden.

### 3.2 Private-key encryption and CPA security

A private-key encryption scheme is $\Pi = (\mathsf{Gen}, \mathsf{Enc}, \mathsf{Dec})$
with $\mathsf{Dec}_k(\mathsf{Enc}_k(m)) = m$.

**The CPA experiment $\mathsf{PrivK}^{\mathsf{cpa}}_{\mathcal{A},\Pi}(n)$ (KL §3.4.2):**

1. $k \leftarrow \mathsf{Gen}(1^n)$.
2. $\mathcal{A}$ is given $1^n$ and oracle access to $\mathsf{Enc}_k(\cdot)$, and outputs $m_0, m_1$ of the same length.
3. A uniform bit $b$ is chosen. $c \leftarrow \mathsf{Enc}_k(m_b)$ is given to $\mathcal{A}$.
4. $\mathcal{A}$ keeps its oracle access and outputs $b'$.
5. The experiment outputs $1$ iff $b' = b$.

**Definition.** $\Pi$ is **CPA-secure** iff for every PPT $\mathcal{A}$ there
exists a negligible $\mathsf{negl}$ such that for all $n$:

$$
\Pr\bigl[\mathsf{PrivK}^{\mathsf{cpa}}_{\mathcal{A},\Pi}(n) = 1\bigr] \le \tfrac12 + \mathsf{negl}(n).
$$

Two consequences:

- $\mathcal{A}$ may ask for encryptions of $m_0$ and $m_1$ themselves, so a
  deterministic $\mathsf{Enc}$ can never be CPA-secure. Encryption must be randomized.
- The adversary in this game **only reads**. It never hands a ciphertext to
  anyone. The definition is silent about an adversary who modifies ciphertexts.

### 3.3 CBC mode

A block cipher encrypts one block. A **mode of operation** extends it to long
messages (KL §3.6.3).

**ECB** encrypts each block independently: $c_i := F_k(m_i)$. It is
deterministic, so it is not CPA-secure, and equal plaintext blocks give equal
ciphertext blocks, so it is not even secure against an eavesdropper. Never used.

**CBC.** To encrypt $m = m_1, \dots, m_t$ (each $m_i$ one block):

1. Choose a uniform $IV \in \{0,1\}^\ell$ and set $c_0 := IV$.
2. For $i = 1, \dots, t$: $c_i := F_k(c_{i-1} \oplus m_i)$.
3. Output $c_0, c_1, \dots, c_t$.

To decrypt: for $i = 1, \dots, t$,

$$
m_i := F_k^{-1}(c_i) \oplus c_{i-1}.
$$

**Theorem 3.32 (KL).** If $F$ is a pseudorandom permutation, then CBC mode is
CPA-secure.

Two conditions sit inside that theorem:

- **The IV is uniform and fresh for every message.** Using the last ciphertext
  block of the previous message as the next IV ("chained CBC") is broken by a
  chosen-plaintext attack, because the adversary then knows the IV before it
  chooses its message (KL §3.6.3).
- **Messages are a whole number of blocks.** Real messages are padded first. With
  PKCS #7, if $b$ more bytes are needed to reach a block boundary
  ($1 \le b \le 16$), append the byte $b$ repeated $b$ times. A message already on
  a boundary gets a full block of padding (KL §5.1.1).

### 3.4 Attack: flipping bits through the IV

CBC is **malleable**: Eve can change a ciphertext so that the plaintext changes
in a way she controls, without knowing the key.

**Setting.** Eve sees $(IV, c_1, \dots, c_t)$ in transit and knows the first
plaintext block $m_1$. She wants Bob to receive $m_1'$ instead.

**Attack.** Compute $\delta := m_1 \oplus m_1'$ and forward
$(IV \oplus \delta,\ c_1, \dots, c_t)$.

**Why it works.** Bob's first block is

$$
\begin{aligned}
\tilde m_1 &= F_k^{-1}(c_1) \oplus (IV \oplus \delta) && \text{(CBC decryption, } c_0 = IV \oplus \delta\text{)} \\
&= \bigl(F_k^{-1}(c_1) \oplus IV\bigr) \oplus \delta && \text{(} \oplus \text{ is associative)} \\
&= m_1 \oplus \delta && \text{(CBC decryption of the original)} \\
&= m_1 \oplus m_1 \oplus m_1' && \text{(definition of } \delta\text{)} \\
&= m_1'. && \text{(} x \oplus x = 0\text{)}
\end{aligned}
$$

For $i \ge 2$, $\tilde m_i = F_k^{-1}(c_i) \oplus c_{i-1}$ uses only unmodified
blocks, so the rest of the message is intact and the padding is still valid.

**Success probability.** If Eve knows $m_1$, the attack succeeds with probability
$1$. If she only knows that $m_1$ is uniform over a set of $s$ candidates and
guesses one, she succeeds with probability $\tfrac1s$ (D1).

The same idea works further in: XORing $\delta$ into $c_{i-1}$ changes $m_i$ to
$m_i \oplus \delta$, at the cost of turning $m_{i-1}$ into garbage. Only the IV
can be changed with no collateral damage.

**This does not contradict Theorem 3.32.** The CPA adversary never submits a
ciphertext for decryption. The theorem is true and the attack works, because the
attack is outside the definition.

### 3.5 CCA security

The definition that does cover a ciphertext-modifying adversary:

**The CCA experiment $\mathsf{PrivK}^{\mathsf{cca}}_{\mathcal{A},\Pi}(n)$ (KL §5.1, Def. 5.1):**
as the CPA experiment, but $\mathcal{A}$ also has oracle access to
$\mathsf{Dec}_k(\cdot)$, before and after the challenge. The only restriction is
that it may not query the challenge ciphertext $c$ itself. $\Pi$ is
**CCA-secure** iff every PPT $\mathcal{A}$ wins with probability at most
$\tfrac12 + \mathsf{negl}(n)$.

**CBC mode is not CCA-secure.** The attack of §3.4, written as a CCA adversary:

1. Output $m_0 := 0^\ell$ and $m_1 := 1^\ell$ (one block each).
2. Receive the challenge $c = (IV, c_1)$.
3. Let $\delta := 0^{\ell-1}1$. Query $\mathsf{Dec}_k(IV \oplus \delta,\ c_1)$. This is allowed because it differs from $c$.
4. The answer is $m_b \oplus \delta$ by §3.4. Output $b' := 0$ if the answer is $0^{\ell-1}1$, and $b' := 1$ otherwise.

$$
\Pr\bigl[\mathsf{PrivK}^{\mathsf{cca}}_{\mathcal{A},\Pi}(n) = 1\bigr] = 1.
$$

**Padding-oracle attack (KL §5.1.1).** The decryption oracle does not have to be
a full one. Suppose a receiver reveals a single bit per ciphertext: whether the
padding was valid. An attacker modifies the second-to-last block, watches for
errors, and recovers the padding length and then the plaintext, one byte at a
time, at a cost of at most 256 queries per byte. A one-bit leak from decryption
is enough to lose the whole message. The lesson for the protocol: a receiver must
not process, or react differently to, ciphertexts that Eve made.

---

## 4. Stage 1b: message authentication and authenticated encryption

Encryption gives secrecy. It gives no integrity. Integrity needs its own tool.

### 4.1 Message authentication codes

A MAC is $\Pi = (\mathsf{Gen}, \mathsf{Mac}, \mathsf{Vrfy})$: $t \leftarrow \mathsf{Mac}_k(m)$
produces a **tag**, and $\mathsf{Vrfy}_k(m, t) \in \{0,1\}$ checks it, with
$\mathsf{Vrfy}_k(m, \mathsf{Mac}_k(m)) = 1$.

**The experiment $\mathsf{Mac\text{-}forge}_{\mathcal{A},\Pi}(n)$ (KL §4.2, Def. 4.2):**

1. $k \leftarrow \mathsf{Gen}(1^n)$.
2. $\mathcal{A}$ is given $1^n$ and oracle access to $\mathsf{Mac}_k(\cdot)$. Let $\mathcal{Q}$ be the set of messages it queried.
3. $\mathcal{A}$ outputs $(m, t)$.
4. The experiment outputs $1$ iff $\mathsf{Vrfy}_k(m, t) = 1$ and $m \notin \mathcal{Q}$.

**Definition.** $\Pi$ is **existentially unforgeable under an adaptive
chosen-message attack** ("secure") iff for every PPT $\mathcal{A}$ there exists a
negligible $\mathsf{negl}$ such that for all $n$:

$$
\Pr\bigl[\mathsf{Mac\text{-}forge}_{\mathcal{A},\Pi}(n) = 1\bigr] \le \mathsf{negl}(n).
$$

This is a compute game with baseline $0$.

**Strong security (Def. 4.3).** Let $\mathcal{Q}$ instead be the set of
**pairs** $(m, t)$ returned by the oracle; $\mathcal{A}$ wins with any valid pair
not in $\mathcal{Q}$. A new tag on an old message now counts as a forgery. A
deterministic MAC with **canonical verification** (recompute the tag and compare)
that is secure is also strongly secure.

**What the definition does not cover: replay.** Verification is stateless. A pair
$(m, t)$ that verified once verifies forever. KL says this directly in §4.2:
replay must be handled above the MAC. This is Chapter 5 here.

**Timing.** Tags must be compared in constant time. A comparison that stops at
the first wrong byte leaks how many leading bytes were right, and an attacker can
then find a valid tag byte by byte (KL §4.2).

### 4.2 HMAC

A hash function maps long inputs to short digests. It is **collision resistant**
if no PPT adversary can find $x \ne x'$ with $H(x) = H(x')$ except with
negligible probability (KL §6.1, Def. 6.2). SHA-256 is a Merkle-Damgård hash with
a 256-bit output.

The obvious MAC, $t := H(k \Vert m)$, is **insecure** for Merkle-Damgård hashes:
from $H(k \Vert m)$ anyone can compute $H(k \Vert m \Vert \text{pad} \Vert m')$
without knowing $k$ (a length-extension attack, KL §6.3).

**HMAC (KL §6.3.2)** hashes twice, with two keys derived from $k$:

$$
\mathsf{HMAC}_k(m) := H\Bigl((k \oplus \mathsf{opad}) \,\Vert\, H\bigl((k \oplus \mathsf{ipad}) \,\Vert\, m\bigr)\Bigr),
$$

where $\mathsf{ipad}$ and $\mathsf{opad}$ are fixed constants. The outer hash
hides the inner digest, which removes the length extension. HMAC is a secure MAC
under assumptions on the compression function of $H$. It is deterministic with
canonical verification, so it is strongly secure.

### 4.3 Authenticated encryption

**Unforgeable encryption (KL §5.2, Def. 5.2).** In
$\mathsf{Enc\text{-}Forge}_{\mathcal{A},\Pi}(n)$, $\mathcal{A}$ has an encryption
oracle and outputs a ciphertext $c$. It wins iff $\mathsf{Dec}_k(c) = m \ne \bot$
and $m$ was never queried. $\Pi$ is **unforgeable** iff every PPT $\mathcal{A}$
wins with negligible probability.

**Definition 5.3 (KL).** A private-key encryption scheme is an **authenticated
encryption (AE) scheme** iff it is CCA-secure and unforgeable.

### 4.4 Three ways to combine, one that works

Let $\Pi_E$ be CPA-secure and $\Pi_M$ a strongly secure MAC, with **independent**
keys $k_E, k_M$ (KL §5.3.1).

| Approach | Sent | Verdict |
|---|---|---|
| Encrypt-and-authenticate | $c \leftarrow \mathsf{Enc}_{k_E}(m)$, $t \leftarrow \mathsf{Mac}_{k_M}(m)$ | Not secure in general: the tag is computed on $m$ and may leak it; a deterministic MAC reveals when a message repeats |
| Authenticate-then-encrypt | $c \leftarrow \mathsf{Enc}_{k_E}(m \Vert t)$ | Not secure in general: the receiver decrypts before it can check anything, which is exactly the padding-oracle setting |
| Encrypt-then-authenticate | $c \leftarrow \mathsf{Enc}_{k_E}(m)$, $t \leftarrow \mathsf{Mac}_{k_M}(c)$ | Secure |

**Construction 5.6 (KL), encrypt-then-authenticate.**

- $\mathsf{Gen}'$: choose independent uniform $k_E, k_M$.
- $\mathsf{Enc}'_{(k_E, k_M)}(m)$: $c \leftarrow \mathsf{Enc}_{k_E}(m)$; $t \leftarrow \mathsf{Mac}_{k_M}(c)$; output $\langle c, t \rangle$.
- $\mathsf{Dec}'_{(k_E, k_M)}(\langle c, t \rangle)$: if $\mathsf{Vrfy}_{k_M}(c, t) \ne 1$ output $\bot$; otherwise output $\mathsf{Dec}_{k_E}(c)$.

**Theorem 5.7 (KL).** If $\Pi_E$ is CPA-secure and $\Pi_M$ is strongly secure,
then Construction 5.6 is an authenticated encryption scheme.

**Proof skeleton.** Call a ciphertext $\langle c, t \rangle$ **new** if
$\mathcal{A}$ did not get it from its encryption oracle or as the challenge, and
**valid** if $\mathsf{Vrfy}_{k_M}(c, t) = 1$. Let $\mathsf{ValidQuery}$ be the
event that $\mathcal{A}$ submits a new, valid ciphertext to its decryption oracle.

- *$\Pr[\mathsf{ValidQuery}]$ is negligible.* A new valid $\langle c, t \rangle$
  is a strong forgery against $\Pi_M$. The reduction $\mathcal{A}_M$ chooses $k_E$
  itself, answers encryption queries using its $\mathsf{Mac}$ oracle, guesses
  which of the $q$ decryption queries is the first new valid one, and outputs it.
  The guess costs a factor $q$ (Guess, G12).
- *Without $\mathsf{ValidQuery}$, the decryption oracle is useless.* Every answer
  is either a message $\mathcal{A}$ already knows or $\bot$. So a CPA adversary
  $\mathcal{A}_E$ can simulate the oracle with no key at all (Sim, G6).

The bookkeeping is the bad-event pattern (G8):

$$
\begin{aligned}
\Pr[\mathcal{A} \text{ wins}] &\le \Pr[\mathsf{ValidQuery}] + \Pr[\mathcal{A} \text{ wins} \wedge \overline{\mathsf{ValidQuery}}] && \text{(G8)} \\
&\le q(n) \cdot \mathsf{negl}_M(n) + \Pr\bigl[\mathsf{PrivK}^{\mathsf{cpa}}_{\mathcal{A}_E,\Pi_E}(n) = 1\bigr] && \text{(G12; Sim, G6)} \\
&\le q(n) \cdot \mathsf{negl}_M(n) + \tfrac12 + \mathsf{negl}_E(n). && \text{(CPA security of } \Pi_E\text{)}
\end{aligned}
$$

The extra term is negligible because $q$ is polynomial (NeglCl, F2).
Unforgeability follows from the first bullet alone.

**Three things the implementation must get right.**

1. **Independent keys.** KL gives a CPA-secure scheme and a strongly secure MAC
   that, used with the same key, send the message in the clear. Different
   primitives always get independent keys.
2. **The tag covers everything the receiver will act on.** In CBC that includes
   the IV. A tag over $c_1, \dots, c_t$ alone would leave the attack of §3.4 intact.
3. **Verify before decrypting.** Then padding is only ever checked on ciphertexts
   the sender produced, and the padding oracle is gone.

**What Eve's tampering attack now needs.** Any modified frame is a new pair
$(c, t)$, so getting it accepted is a strong forgery. By strong security that
happens with negligible probability. Heuristically, if HMAC-SHA256 behaves like a
random function, one blind guess at a 256-bit tag is right with probability
$2^{-256}$ (D1), and $q$ guesses succeed with probability at most
$q \cdot 2^{-256}$ (union bound, A5).

**Associated data (KL §5.3.1).** To authenticate data $d$ that is sent in the
clear alongside the ciphertext, compute $t \leftarrow \mathsf{Mac}_{k_M}(d \Vert c)$.
Stage 1c uses this for the header.

---

## 5. Stage 1c: sessions

Authenticated encryption protects each message on its own. A conversation is a
sequence of messages, and the AE definition says nothing about sequences.
KL §5.4 lists what an active adversary can still do to a session in which every
message is AE-protected under one key:

| Attack | What Eve does | Why AE allows it |
|---|---|---|
| Replay | sends a recorded ciphertext again | it is a genuine ciphertext; it decrypts and verifies |
| Reordering | delivers $c_2$ before $c_1$ | each is valid on its own |
| Dropping | discards a ciphertext | nothing can prevent this; the goal is to detect it |
| Reflection | sends Alice's ciphertext back to Alice | one key serves both directions |

None of these is a forgery. Eve creates nothing new, so none contradicts
Theorem 5.7.

**The fix (KL §5.4).** The parties keep state.

- Two **counters**, one per direction, starting at $0$. The sender includes its
  counter with each message and increments it. The receiver accepts only the
  value it expects and then increments.
- A **direction bit**, different for the two directions.

KL encrypts $b \Vert \mathsf{ctr} \Vert m$. This project sends the direction and
counter in the clear and puts them under the MAC as associated data, which gives
the same guarantee: Eve cannot change them without forging a tag.

Counters defeat replay and reordering and expose dropping, since any gap makes
every later counter wrong. The direction bit defeats reflection. KL notes the
common alternative for reflection: independent keys for the two directions.

---

## 6. Stage 2: key exchange

Everything so far assumed Alice and Bob already share a uniform secret key.
Key exchange removes that assumption.

### 6.1 Cyclic groups and the Diffie-Hellman problems

A finite group $\mathbb{G}$ of order $q$ is **cyclic** if some $g$ (a
**generator**) satisfies $\mathbb{G} = \{g^0, g^1, \dots, g^{q-1}\}$ (J16). If
$q$ is prime, every element except the identity is a generator (J17). The map
$x \mapsto g^x$ is a bijection from $\mathbb{Z}_q$ to $\mathbb{G}$ (J22), so a
uniform exponent gives a uniform group element (Bij, D8).

A **group-generation algorithm** $\mathcal{G}$ outputs
$(\mathbb{G}, q, g) \leftarrow \mathcal{G}(1^n)$ with $q$ an $n$-bit number (J21).
Hardness is always stated relative to $\mathcal{G}$.

Three problems, with $x, y, z$ uniform and independent in $\mathbb{Z}_q$ (KL §9.3.2):

| Problem | Given | Task |
|---|---|---|
| Discrete log (DLog) | $g, g^x$ | find $x$ |
| Computational Diffie-Hellman (CDH) | $g, g^x, g^y$ | compute $g^{xy}$ |
| Decisional Diffie-Hellman (DDH) | $g, g^x, g^y$, and $h$ | decide whether $h = g^{xy}$ or $h = g^z$ |

**Definition 9.64 (KL).** DDH is **hard relative to $\mathcal{G}$** iff for every
PPT $D$ there exists a negligible $\mathsf{negl}$ such that for all $n$:

$$
\Bigl|\Pr\bigl[D(\mathbb{G}, q, g, g^x, g^y, g^z) = 1\bigr] - \Pr\bigl[D(\mathbb{G}, q, g, g^x, g^y, g^{xy}) = 1\bigr]\Bigr| \le \mathsf{negl}(n).
$$

As problems, DDH $\le$ CDH $\le$ DLog (Reduce, G9): a DLog solver computes
$g^{xy}$, and a CDH solver decides DDH. So DDH hard $\Rightarrow$ CDH hard
$\Rightarrow$ DLog hard, and DDH is the strongest of the three assumptions
(Stronger, G10).

DDH is **false** in all of $\mathbb{Z}_p^*$, where the parity of an exponent
leaks. It is assumed in prime-order subgroups and in suitable elliptic-curve
groups (KL §9.3.3, §9.3.4).

### 6.2 Security against an eavesdropper

**The experiment $\mathsf{KE}^{\mathsf{eav}}_{\mathcal{A},\Pi}(n)$ (KL §11.3, Def. 11.1):**

1. Two parties holding $1^n$ run the protocol $\Pi$. This produces a transcript $\tau$ of all messages sent and a key $k$ output by both parties.
2. A uniform bit $b$ is chosen. If $b = 0$ set $\hat k := k$. If $b = 1$ choose $\hat k$ uniformly from the key space.
3. $\mathcal{A}$ is given $(\tau, \hat k)$ and outputs $b'$.
4. The experiment outputs $1$ iff $b' = b$.

**Definition.** $\Pi$ is **secure in the presence of an eavesdropper** iff for
every PPT $\mathcal{A}$ there exists a negligible $\mathsf{negl}$ such that for all $n$:

$$
\Pr\bigl[\mathsf{KE}^{\mathsf{eav}}_{\mathcal{A},\Pi}(n) = 1\bigr] \le \tfrac12 + \mathsf{negl}(n).
$$

The requirement is strong in one way: the key must look *uniform* given the
transcript, not merely be hard to compute. It is weak in another: $\mathcal{A}$
sees $\tau$ and sends nothing. The adversary is passive by definition.

### 6.3 The Diffie-Hellman protocol

**Construction 11.2 (KL).**

1. Alice runs $(\mathbb{G}, q, g) \leftarrow \mathcal{G}(1^n)$, chooses uniform $x \in \mathbb{Z}_q$, computes $h_A := g^x$, and sends $(\mathbb{G}, q, g, h_A)$.
2. Bob chooses uniform $y \in \mathbb{Z}_q$, computes $h_B := g^y$, sends $h_B$, and outputs $k_B := h_A^{\,y}$.
3. Alice outputs $k_A := h_B^{\,x}$.

**Correctness.**

$$
\begin{aligned}
k_A &= (g^y)^x && \text{(definition of } k_A, h_B\text{)} \\
&= g^{xy} && \text{(exponent rule, J6)} \\
&= (g^x)^y && \text{(exponent rule, J6)} \\
&= k_B. && \text{(definition of } k_B, h_A\text{)}
\end{aligned}
$$

**Theorem 11.3 (KL).** If DDH is hard relative to $\mathcal{G}$, then
Diffie-Hellman key exchange is secure in the presence of an eavesdropper, with
the key space taken to be $\mathbb{G}$.

**Proof.** Let $\mathcal{A}$ be a PPT eavesdropper. Build a DDH distinguisher
$D$: on input $(\mathbb{G}, q, g, h_1, h_2, h_3)$, run $\mathcal{A}$ on transcript
$\tau := (\mathbb{G}, q, g, h_1, h_2)$ and candidate key $\hat k := h_3$, and
output the bit $\mathcal{A}$ outputs.

*Simulation (Sim, G6).* If $h_3 = g^{xy}$, then $\mathcal{A}$ sees a real
transcript with the real key: exactly its view when $b = 0$. If $h_3 = g^z$ with
$z$ uniform and independent, then $h_3$ is a uniform element of $\mathbb{G}$
(Bij, D8), independent of $\tau$: exactly its view when $b = 1$.

*Bookkeeping.*

$$
\begin{aligned}
\Pr\bigl[\mathsf{KE}^{\mathsf{eav}}_{\mathcal{A},\Pi}(n) = 1\bigr]
&= \tfrac12 + \tfrac12\Bigl(\Pr[b' = 1 \mid b = 1] - \Pr[b' = 1 \mid b = 0]\Bigr) && \text{(G1)} \\
&= \tfrac12 + \tfrac12\Bigl(\Pr\bigl[D(\dots, g^z) = 1\bigr] - \Pr\bigl[D(\dots, g^{xy}) = 1\bigr]\Bigr) && \text{(Sim, G6)} \\
&\le \tfrac12 + \tfrac12\,\Bigl|\Pr\bigl[D(\dots, g^z) = 1\bigr] - \Pr\bigl[D(\dots, g^{xy}) = 1\bigr]\Bigr| && \text{(} x \le |x| \text{, E5)} \\
&\le \tfrac12 + \tfrac12\,\mathsf{negl}(n). && \text{(DDH, Def. 9.64)}
\end{aligned}
$$

### 6.4 Elliptic-curve groups and X25519

The project uses an elliptic-curve group (KL §9.3.4). An elliptic curve over
$\mathbb{F}_p$ is the set of solutions of $y^2 = x^3 + ax + b \bmod p$ together
with a point at infinity $\mathcal{O}$; with the chord-and-tangent addition law
it is an abelian group (J32). It is written additively:

| Multiplicative | Additive (curves) |
|---|---|
| generator $g$ | base point $G$ |
| $g^x$ | $xG$ |
| $(g^x)^y = g^{xy}$ | $y(xG) = (xy)G$ |
| find $x$ from $g^x$ | find $x$ from $xG$ |

Diffie-Hellman on a curve (J35): Alice sends $A := aG$, Bob sends $B := bG$, and
both compute $aB = bA = (ab)G$.

**Why curves.** The best known attacks on well-chosen curves are generic and cost
about $\sqrt{q}$ group operations. In $\mathbb{Z}_p^*$ the number field sieve is
far faster. For 128-bit security (KL §10.4, M7):

| Setting | Size |
|---|---|
| Subgroup of $\mathbb{Z}_p^*$ | $p$: 3072 bits, $q$: 256 bits |
| Elliptic curve | group order: 256 bits |
| RSA modulus | 3072 bits |

**X25519** is Diffie-Hellman on Curve25519, over $p = 2^{255} - 19$ (J34). The
curve's order is not prime; the function works in its large prime-order
subgroup. Shares and the shared value are 32 bytes.

### 6.5 From a group element to keys

Theorem 11.3 says $g^{xy}$ looks like a uniform **group element**. Encryption and
MAC keys must be uniform **bit strings**. KL §11.3 says to apply a
key-derivation function to the shared element.

**Definition 6.12 (KL).** A distribution has $m$ bits of **min-entropy** if every
value occurs with probability at most $2^{-m}$.

A **key-derivation function** turns a high-min-entropy value into a
close-to-uniform string (KL §6.6.4). If $H$ is modeled as a random oracle (L4),
$H$ is a good KDF: an attacker making $q$ queries hits the secret input $X$ with
probability at most $q \cdot 2^{-m}$ (union bound, A5), and unless it does,
$H(X)$ is uniform from its point of view.

The project uses HKDF, a standardized KDF built from HMAC, to produce 64 bytes
and splits them into $k_E$ and $k_M$. That also delivers the independent keys
Theorem 5.7 needs. The two shares go in as salt, which ties the keys to this
particular handshake.

### 6.6 Attack: man in the middle

**Setting.** Eve is active and sits between Alice and Bob.

**Attack.**

1. Alice sends $h_A = g^x$. Eve keeps it, chooses $e_2$, and sends $g^{e_2}$ to Bob.
2. Bob sends $h_B = g^y$. Eve keeps it, chooses $e_1$, and sends $g^{e_1}$ to Alice.
3. Alice outputs $k_A = (g^{e_1})^x$. Bob outputs $k_B = (g^{e_2})^y$.

Eve computes both keys from what she holds (J6):

$$
\begin{aligned}
(h_A)^{e_1} &= (g^x)^{e_1} && \text{(definition of } h_A\text{)} \\
&= (g^{e_1})^x && \text{(exponent rule, J6)} \\
&= k_A, && \text{(definition of } k_A\text{)}
\end{aligned}
$$

$$
\begin{aligned}
(h_B)^{e_2} &= (g^y)^{e_2} && \text{(definition of } h_B\text{)} \\
&= (g^{e_2})^y && \text{(exponent rule, J6)} \\
&= k_B. && \text{(definition of } k_B\text{)}
\end{aligned}
$$

From then on, for each ciphertext from Alice, Eve decrypts with the keys derived
from $k_A$, reads or changes the message, and re-encrypts with the keys derived
from $k_B$; and the reverse for Bob's messages.

**Success probability.** $1$. Every message either party receives is distributed
exactly as in an honest run: a uniform group element in the handshake, and
correctly encrypted and authenticated frames with correct counters afterwards.
Neither party can detect anything (KL §11.3).

**This does not contradict Theorem 11.3.** The theorem covers adversaries who are
handed $\tau$ and send nothing. Eve sends messages.

**Authenticated encryption does not help.** Stages 1b and 1c guarantee that
frames come from someone holding the key. Eve holds the key. The problem is not
the channel but whom the key is shared with.

KL is explicit that security against a man in the middle "cannot be achieved
without the parties sharing some information in advance" (§11.3). Stage 3
supplies that information.

---

## 7. Stage 3: signatures and authenticated key exchange

### 7.1 Digital signatures

**Definition 13.1 (KL).** A signature scheme is three PPT algorithms
$\Pi = (\mathsf{Gen}, \mathsf{Sign}, \mathsf{Vrfy})$:

- $(pk, sk) \leftarrow \mathsf{Gen}(1^n)$.
- $\sigma \leftarrow \mathsf{Sign}_{sk}(m)$.
- $b := \mathsf{Vrfy}_{pk}(m, \sigma)$, with $b = 1$ meaning valid.

Correctness: $\mathsf{Vrfy}_{pk}(m, \mathsf{Sign}_{sk}(m)) = 1$ except with
negligible probability over $\mathsf{Gen}$.

**The experiment $\mathsf{Sig\text{-}forge}_{\mathcal{A},\Pi}(n)$ (KL §13.2):**

1. $(pk, sk) \leftarrow \mathsf{Gen}(1^n)$.
2. $\mathcal{A}$ is given $pk$ and oracle access to $\mathsf{Sign}_{sk}(\cdot)$. Let $\mathcal{Q}$ be the set of messages it queried.
3. $\mathcal{A}$ outputs $(m, \sigma)$.
4. The experiment outputs $1$ iff $\mathsf{Vrfy}_{pk}(m, \sigma) = 1$ and $m \notin \mathcal{Q}$.

**Definition 13.2 (KL).** $\Pi$ is **existentially unforgeable under an adaptive
chosen-message attack** iff for every PPT $\mathcal{A}$ there exists a negligible
$\mathsf{negl}$ such that for all $n$:

$$
\Pr\bigl[\mathsf{Sig\text{-}forge}_{\mathcal{A},\Pi}(n) = 1\bigr] \le \mathsf{negl}(n).
$$

**Signatures versus MACs.**

| | MAC | Signature |
|---|---|---|
| Keys | one shared secret per pair | one key pair per signer |
| Who can verify | holders of the secret | anyone with $pk$ |
| Needs a shared secret first | yes | no, only an authentic $pk$ |

The last row is why stage 3 uses signatures. A MAC would need the shared key the
handshake is trying to create.

"Signing is encryption with the private key" is wrong. It describes only plain
RSA, which is insecure, as §7.3 shows.

### 7.2 RSA

$\mathsf{GenRSA}(1^n)$ outputs $(N, e, d)$ with $N = pq$ for $n$-bit primes
$p, q$, $\gcd(e, \phi(N)) = 1$, and $ed = 1 \bmod \phi(N)$ (K5). Then
$f_e(x) := [x^e \bmod N]$ is a permutation of $\mathbb{Z}_N^*$ with inverse $f_d$
(K4).

**The RSA assumption (KL Def. 9.46, K6).** Given $(N, e, y)$ with $y$ uniform in
$\mathbb{Z}_N^*$, no PPT algorithm outputs $x$ with $x^e = y \bmod N$ except with
negligible probability.

The assumption is about a **uniform** $y$. It says nothing when the adversary
gets to influence $y$.

### 7.3 Plain RSA signatures and two forgeries

**Plain RSA signatures (KL §13.4.1).** $pk = (N, e)$, $sk = (N, d)$.
$\mathsf{Sign}_{sk}(m) := [m^d \bmod N]$. $\mathsf{Vrfy}_{pk}(m, \sigma) = 1$ iff
$\sigma^e = m \bmod N$.

**Attack 1: no-message attack.** Given only $pk$:

1. Choose any $\sigma \in \mathbb{Z}_N^*$.
2. Set $m := [\sigma^e \bmod N]$ and output $(m, \sigma)$.

$\mathsf{Vrfy}$ checks $\sigma^e = m \bmod N$, which holds by construction, and
$\mathcal{Q} = \emptyset$. Success probability $1$. Eve does not choose $m$, but
the definition does not require her to.

**Attack 2: forging a chosen message with two queries.** To forge on a chosen
$m \in \mathbb{Z}_N^*$:

1. Choose uniform $m_1 \in \mathbb{Z}_N^*$ and set $m_2 := [m \cdot m_1^{-1} \bmod N]$.
2. Query the signing oracle for $\sigma_1$ on $m_1$ and $\sigma_2$ on $m_2$.
3. Output $(m,\ \sigma := [\sigma_1 \sigma_2 \bmod N])$.

$$
\begin{aligned}
\sigma^e &= (\sigma_1 \sigma_2)^e && \text{(definition of } \sigma\text{)} \\
&= \sigma_1^{\,e} \cdot \sigma_2^{\,e} && \text{(exponent rule in an abelian group, J6)} \\
&= m_1 \cdot m_2 && \text{(} \sigma_i = m_i^d \text{ and K4)} \\
&= m \bmod N. && \text{(definition of } m_2\text{)}
\end{aligned}
$$

Success probability $1$, provided $m \notin \{m_1, m_2\}$, which fails only with
negligible probability over the choice of $m_1$.

Both attacks exploit the algebraic structure of $x \mapsto x^d$.

### 7.4 RSA-FDH and RSA-PSS

**Construction 13.6 (KL), RSA-FDH.** Let $H : \{0,1\}^* \to \mathbb{Z}_N^*$ be a
hash function.

- $\mathsf{Sign}_{sk}(m) := [H(m)^d \bmod N]$.
- $\mathsf{Vrfy}_{pk}(m, \sigma) = 1$ iff $\sigma^e = H(m) \bmod N$.

Hashing breaks both attacks: attack 1 would need a preimage of $\sigma^e$ under
$H$, and attack 2 would need messages with
$H(m) = H(m_1) \cdot H(m_2) \bmod N$.

**Theorem 13.7 (KL).** If the RSA problem is hard relative to $\mathsf{GenRSA}$
and $H$ is modeled as a random oracle, then RSA-FDH is existentially unforgeable.

**Proof skeleton.** Given an RSA challenge $(N, e, y)$, the reduction
$\mathcal{A}'$ runs the forger $\mathcal{A}$ with $pk = (N, e)$ and answers its
random-oracle queries itself (L4):

- It guesses the index $j$ of the hash query whose message will be forged, and
  answers that query with $y$.
- It answers every other hash query $m_i$ by choosing uniform $\sigma_i$ and
  returning $[\sigma_i^{\,e} \bmod N]$. This is uniform because $f_e$ is a
  permutation (K4; Bij, D8), and $\mathcal{A}'$ now knows the signature $\sigma_i$
  on $m_i$, so it can answer signing queries without $d$.
- If $\mathcal{A}$ forges on the $j$-th message, its $\sigma$ satisfies
  $\sigma^e = y$, which is the RSA solution.

With $q$ the number of hash queries (Guess, G12):

$$
\Pr\bigl[\mathsf{RSA\text{-}inv}_{\mathcal{A}',\mathsf{GenRSA}}(n) = 1\bigr] = \frac{\Pr\bigl[\mathsf{Sig\text{-}forge}_{\mathcal{A},\Pi}(n) = 1\bigr]}{q(n)}.
$$

Since $q$ is polynomial, a non-negligible forging probability would give a
non-negligible inversion probability (F3).

**The random-oracle model** treats $H$ as a uniformly random function that
everyone, including the adversary, can only query (KL §6.5, L4). It is a model,
not an assumption: no real hash function is a random oracle. A proof in it shows
the scheme has no weakness other than one in the hash function.

**RSA-PSS.** KL notes (§13.4.2) that a randomized variant of RSA-FDH has been in
the PKCS #1 standard since version 2.1. That scheme is RSA-PSS, and it is what
the project uses, with SHA-256 and a 3072-bit modulus (128-bit security, M7). It
has the same shape as RSA-FDH: hash and encode the message into an element of
$\mathbb{Z}_N^*$, then apply $f_d$.

Schnorr-family signatures (ECDSA, Ed25519) are deliberately not used.

### 7.5 Authenticating the key exchange

**Protocol.** Alice and Bob hold long-term signing keys and each holds the
other's authentic public key. They run Diffie-Hellman, and each signs the
transcript: a role label, both shares, and both parties' identities.

**Why the attack of §6.6 now fails.** Let $A, B$ be the honest shares. Suppose Eve
replaces Bob's share, so Alice sees $\tilde B \ne B$. Alice accepts only if she
receives a valid signature under $pk_B$ on the message

$$
M := \text{label}_{\text{responder}} \,\Vert\, A \,\Vert\, \tilde B \,\Vert\, \mathit{id}_A \,\Vert\, \mathit{id}_B.
$$

Bob signs only transcripts containing shares he generated himself, and he
generates a fresh uniform share for each run. So Bob has never signed $M$, except
with the negligible probability that one of his own shares equals $\tilde B$.
Making Alice accept therefore means producing a valid signature on a message
outside $\mathcal{Q}$: a forgery in $\mathsf{Sig\text{-}forge}$, which happens
with negligible probability (Def. 13.2). The same argument protects Bob through
Alice's signature.

If Eve replaces neither share, she has been passive during the handshake, and
Theorem 11.3 applies to the key.

**Why the transcript, not just one's own share.** If Bob signed only $B$, Eve
could record a signed share from an old run and replay it; and the signature
would not bind the key to this run or to this peer. Signing both shares and both
identities ties each signature to one handshake between two named parties. The
role label stops one party's signature from being accepted as the other's.

**Status of this argument.** KL gives no formal definition of key exchange
against active adversaries and remarks that one would be complicated (§11.3). The argument above is a reduction sketch, not a theorem from the book.
The same pattern, Diffie-Hellman with a signature over the handshake, is the
idea behind the TLS handshake that KL describes in §13.7.

### 7.6 Authentic public keys by fingerprint

Signatures move the problem: Alice must hold Bob's *authentic* public key. If Eve
can substitute her own public key, she signs her own shares and the attack of
§6.6 returns.

The scalable answer is certificates (KL §13.6), which the project leaves out.
Instead, each user compares a short **fingerprint** of the peer's key over a
channel Eve does not control. This is the advance information that §6.6 said
any defence against a man in the middle must have.

**Fingerprinting (KL §6.6.1).** The fingerprint is $H(pk)$ for a
collision-resistant $H$. Alice accepts a received key $pk'$ iff $H(pk')$ equals
the fingerprint she was given.

**What Eve needs.** A key $pk_E \ne pk_B$, for which she knows the private key,
with $H(pk_E) = H(pk_B)$. Since $pk_B$ is fixed and honestly generated, that is a
second preimage, and second-preimage resistance follows from collision
resistance (KL §6.1).

**Why 256 bits.** A generic collision search on an $\ell$-bit hash needs about
$2^{\ell/2}$ evaluations, by the birthday bound: among $q$ uniform values in a
set of size $N$,

$$
\Pr[\text{some two are equal}] \le \frac{q^2}{2N} \qquad \text{(D5)}.
$$

For $\ell = 256$ that is about $2^{128}$ work, matching the 128-bit level of
every other parameter in the project.

---

## 8. Summary: which result backs which stage

| Stage | Construction | Definition met | Result (KL) | What it leaves open |
|---|---|---|---|---|
| 0 | none | none | | everything |
| 1a | AES-CBC | CPA security | Thm. 3.32 | modification: CBC is malleable and not CCA-secure |
| 1b | CBC then HMAC | authenticated encryption (Def. 5.3) | Thm. 5.7 | replay, reordering, dropping, reflection |
| 1c | counters and direction under the MAC | (informal) secure session | §5.4 | the parties need a pre-shared key |
| 2 | X25519, then KDF, then 1c | key exchange secure against an eavesdropper (Def. 11.1) | Thm. 11.3, §6.6.4 | an active adversary: man in the middle |
| 3 | signed transcript, pinned fingerprints | unforgeable signatures (Def. 13.2), collision-resistant hash | Thm. 13.7 for RSA-FDH, §6.6.1 | reduction sketch only; rests on the out-of-band fingerprint check |

Assumptions the final protocol rests on:

- AES is a pseudorandom permutation.
- HMAC-SHA256 is a secure MAC, and SHA-256 is collision resistant.
- DDH is hard in the X25519 group.
- The RSA problem is hard, and the hash in the signature scheme behaves like a random oracle.
- HKDF behaves like a random oracle on the Diffie-Hellman output.
- The fingerprints were compared over a channel Eve did not control.

---

## 9. Appendix: rules

Only the rules cited above. Labels match the course reference files A to M.

### A. Basic probability

**A5. Union bound.** For any events $E_1, \dots, E_r$, with no independence needed,

$$
\Pr\Bigl[\bigcup_{i=1}^{r} E_i\Bigr] \le \sum_{i=1}^{r} \Pr[E_i].
$$

### B. Conditioning

**B2. Multiplication rule (Mult).**

$$
\Pr[E \wedge F] = \Pr[E \mid F] \cdot \Pr[F].
$$

**B4. Law of total probability (LTP).** If $F_1, \dots, F_r$ partition the sample space, then

$$
\begin{aligned}
\Pr[E] &= \sum_{i=1}^{r} \Pr[E \wedge F_i] \\
&= \sum_{i=1}^{r} \Pr[E \mid F_i] \cdot \Pr[F_i].
\end{aligned}
$$

### D. Uniform distributions

**D1. Uniform over a finite set $S$.**

$$
\Pr[X = x] = \frac{1}{|S|} \quad \text{for each } x \in S.
$$

**D5. Collision / birthday bound.** If $q$ values are drawn independently and uniformly from a set of size $N$, then

$$
\Pr[\text{some two are equal}] \le \frac{q(q-1)}{2N} \le \frac{q^2}{2N}.
$$

For $q \approx \sqrt{N}$ the collision probability is a constant, so $n$-bit
random values start colliding after about $2^{n/2}$ draws.

**D8. Bijection preserves uniform (Bij).** If $X$ is uniform on a finite set $S$
and $f : S \to T$ is a bijection, then $f(X)$ is uniform on $T$. Instances:
$x \mapsto g^x$ from $\mathbb{Z}_q$ onto a cyclic group of order $q$;
$x \mapsto [x^e \bmod N]$ on $\mathbb{Z}_N^*$.

### E. Sums and inequalities

**E5. Absolute value.** For every real $x$: $x \le |x|$.

### F. Negligible functions

**F1. Definition.** $\mathsf{negl} : \mathbb{N} \to \mathbb{R}_{\ge 0}$ is
**negligible** iff for every polynomial $q$ there exists $N$ such that

$$
\mathsf{negl}(n) < \frac{1}{q(n)} \quad \text{for all } n > N.
$$

**F2. Closure (NeglCl).** If $\mathsf{negl}_1, \mathsf{negl}_2$ are negligible and
$q$ is a polynomial, then $\mathsf{negl}_1 + \mathsf{negl}_2$ and
$q(n) \cdot \mathsf{negl}_1(n)$ are negligible.

**F3. Non-negligible.** $\varepsilon$ is non-negligible iff there is a polynomial
$q$ with $\varepsilon(n) \ge \frac{1}{q(n)}$ for infinitely many $n$. A
non-negligible function divided by a polynomial is still non-negligible.

### G. Crypto toolkit

**G1. Win-probability identity.** For a bit-guessing game with uniform challenge bit $b$,

$$
\Pr[b' = b] = \tfrac12 + \tfrac12\Bigl(\Pr[b' = 1 \mid b = 1] - \Pr[b' = 1 \mid b = 0]\Bigr).
$$

Derived by LTP (B4) over $b$, Mult (B2), and Unif (D1).

**G2. Gap.** With $\Delta := \Pr[b' = 1 \mid b = 1] - \Pr[b' = 1 \mid b = 0]$,

$$
\Pr[\text{win}] \le \tfrac12 + \mathsf{negl}(n) \quad \iff \quad \Delta \le 2\,\mathsf{negl}(n).
$$

**G4. Distinguishing form.** Indistinguishability of distributions $X, Y$ is

$$
\bigl|\Pr[D(X) = 1] - \Pr[D(Y) = 1]\bigr| \le \mathsf{negl}(n) \quad \text{for all PPT } D.
$$

**G6. Faithful simulation (Sim).** If, conditioned on an event $G$, the
adversary's entire view has exactly the distribution it would have in experiment
$H$, then

$$
\Pr[\text{adv outputs } 1 \mid G] = \Pr[\text{adv outputs } 1 \text{ in } H].
$$

This must be checked explicitly in every reduction.

**G8. Bad-event reasoning.** For any event $E$ and bad event $B$,

$$
\begin{aligned}
\Pr[E] &= \Pr[E \wedge B] + \Pr[E \wedge \bar B] && \text{(LTP, B4)} \\
&\le \Pr[B] + \Pr[E \wedge \bar B].
\end{aligned}
$$

**G9. Ordering problems (Reduce).** $A \le B$ iff any PPT solver for $B$ can be
used as a black box to build a PPT solver for $A$, losing at most a polynomial
factor. Then $A$ is the easier problem.

**G10. Ordering assumptions (Stronger).** If $A \le B$, then "$A$ is hard"
implies "$B$ is hard", and "$A$ is hard" is the stronger assumption. A proof by
reduction shows (hard problem) $\le$ (breaking the scheme).

**G12. Index guess (Guess).** Let $E$ be an event and $I$ a random variable with
values in $\{1, \dots, q\}$. If $J$ is uniform on $\{1, \dots, q\}$ and
independent of $(E, I)$, then

$$
\Pr[E \wedge I = J] = \frac{1}{q} \cdot \Pr[E].
$$

### H. Security games

| Label | Game | Stated in |
|---|---|---|
| H4 | CPA security | §3.2 |
| H6 | CCA security | §3.5 |
| H9, H10 | PRP, strong PRP | §3.1 |
| H11, H12 | MAC unforgeability, strong unforgeability | §4.1 |
| H13, H14 | unforgeable encryption, authenticated encryption | §4.3 |
| H15, H16 | collision resistance, second-preimage resistance | §4.2, §7.6 |
| H20 | signature unforgeability | §7.1 |
| H22 | key exchange against an eavesdropper | §6.2 |
| H23, H24 | CDH, DDH | §6.1 |

### J. Groups

**J6. Exponent rules.** For all $g, h$ in a group and integers $m, n$:

$$
g^{m+n} = g^m g^n, \qquad (g^m)^n = g^{mn},
$$

and, if the group is abelian, $(gh)^m = g^m h^m$. Additive form:
$n(mG) = (mn)G$.

**J16. Cyclic groups.** A finite group of order $m$ is cyclic iff some $g$ has
$\langle g \rangle = \{g^0, \dots, g^{m-1}\} = \mathbb{G}$. Such a $g$ is a generator.

**J17. Prime order.** A group of prime order $q$ is cyclic, and every element
except the identity is a generator.

**J21. Group generation.** $(\mathbb{G}, q, g) \leftarrow \mathcal{G}(1^n)$ outputs
a cyclic group, its order $q$ with $n$ bits, and a generator. Hardness is stated
relative to $\mathcal{G}$.

**J22. Discrete logarithm.** $x \mapsto g^x$ is a bijection
$\mathbb{Z}_q \to \mathbb{G}$; its inverse is $\mathrm{dlog}_g$. DLog is hard
relative to $\mathcal{G}$ iff every PPT $\mathcal{A}$, given
$(\mathbb{G}, q, g, h)$ with $h$ uniform, outputs $\mathrm{dlog}_g(h)$ with
negligible probability.

**J32. Elliptic-curve groups.** $E(\mathbb{F}_p)$ with the chord-and-tangent
addition law is an abelian group with identity $\mathcal{O}$, written additively.
Coordinates are mod $p$; scalars are mod the group order.

**J34. Curves in use.** Work in a prime-order group or the prime-order subgroup
of a curve with a small cofactor. Curve25519 has $p = 2^{255} - 19$ and is used
through its prime-order subgroup.

**J35. Diffie-Hellman on a curve.** Alice sends $A := aG$, Bob sends $B := bG$;
both compute $aB = bA = (ab)G$.

### K. RSA

**K4. RSA permutation.** If $\gcd(e, \phi(N)) = 1$ and
$d = [e^{-1} \bmod \phi(N)]$, then $f_e(x) = [x^e \bmod N]$ is a permutation of
$\mathbb{Z}_N^*$ with inverse $f_d$:

$$
(x^e)^d = x \bmod N \qquad \text{for all } x \in \mathbb{Z}_N^*.
$$

**K5. $\mathsf{GenRSA}$.** On input $1^n$, outputs $(N, e, d)$ with $N$ a product
of two $n$-bit primes, $\gcd(e, \phi(N)) = 1$ and $ed = 1 \bmod \phi(N)$.

**K6. RSA assumption.** In $\mathsf{RSA\text{-}inv}_{\mathcal{A},\mathsf{GenRSA}}(n)$,
$\mathcal{A}$ is given $(N, e, y)$ with $y$ uniform in $\mathbb{Z}_N^*$ and wins
iff it outputs $x$ with $x^e = y \bmod N$. RSA is hard iff every PPT
$\mathcal{A}$ wins with negligible probability.

### L. Random oracles

**L4. Random-oracle model.** A random oracle is a uniformly chosen function that
every party can only query. On a new input it returns a fresh uniform value; on a
repeated input, the same value. A reduction that runs the adversary sees its
queries and chooses the answers, provided they are uniform and consistent. It is
a model, not an assumption.

### M. Key lengths

**M7. Parameters for 128-bit security.** RSA modulus: 3072 bits. Subgroup of
$\mathbb{Z}_p^*$: $p$ of 3072 bits, order $q$ of 256 bits. Elliptic curve: group
order of 256 bits. The group order is twice the security level because generic
discrete-log attacks cost $\sqrt{q}$.
