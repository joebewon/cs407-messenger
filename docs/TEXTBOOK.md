# Breaking and Fixing a Messenger

## Preface

This book follows one small system from no protection at all to a protocol that
withstands every attack in its demo, and explains the cryptography needed at each
step. The source of truth is Katz and Lindell, *Introduction to Modern
Cryptography*, 3rd edition ("KL"); section, definition and theorem numbers refer
to that edition. Networking facts are cited to the standards that define them.
Behaviour specific to Linux is labelled as such.

Probability and algebra steps are cited by rule label, for example "LTP (B4)" or
"Sim (G6)". Every label used is stated in the Appendix.

Every byte listing, cache listing and console line in this book comes from a
real run of the project's code. File names point to the code that performed it.

### How the book is written

This section records the book's method, for its readers and for anyone who edits
it.

The book is one continuous argument. It follows a single protocol through
successive versions, and each chapter moves it from one version to the next.
Every chapter has the same shape.

1. **Where things stand.** A boxed statement of the protocol as the previous chapter left it and the guarantee it provides, stated as a success. The box ends with what then happens to Bob's service, and nothing more.
2. **Eve's move.** A written record of exactly what Eve does in the demo: the bytes before and after, the operation she applies, their human-readable meaning, and the real console output. Where a reader needs background to follow a step, the narrator supplies it in place.
3. **What went wrong.** What the previous guarantee actually said, and why what Eve did lies outside it. This is where the chapter turns formal.
4. **The formal work.** The attack made precise with its success probability, a definition of what being protected must now mean, and the construction and theorem that achieve it.
5. **The new state of the game.** The fix, stated as confidently as the last one. It becomes the next chapter's box.

The characters act but do not speak. Alice and Bob design the protocol and make
its decisions. Eve is a skilled cryptanalyst: she reads specifications, knows how
the algorithms work, and never relies on luck. The narrator does the mathematics,
introduces each formal object before it appears, and unpacks it afterwards. The
narrator does not address the reader's expectations; the structure does that.

The story never replaces the mathematics. Definitions, experiments and theorems
appear complete, with their quantifier order explicit. Derivations go one rule
per line, each line annotated. An informal sentence never contradicts the formal
statement it surrounds, and an intuition is always marked as one.

---

## Prologue: the setting

Bob runs a payment service. It accepts commands over the network, one per
message, in a published format:

```
pay <payee> <amount> <currency>
```

Here `<payee>` is a lowercase name, `<amount>` a positive whole number and
`<currency>` a three-letter code, separated by single spaces. The service's
manual documents the format, and anyone may read it.

Alice is a customer. She sends Bob's service payment orders, and the service
carries them out. Her standard order, sent whenever she settles her account with
Bob, is

```
pay bob 100 usd
```

which orders a payment of 100 dollars to Bob. Every chapter of this book follows
this one command.

Alice's machine and Bob's are connected by a network. Neither of them owns it.
Their bytes pass through hardware and software that belong to other people, and
which of those people are present on a given day is not something Alice or Bob
can check.

Eve is one of them. She is a malicious cryptanalyst, and a very good one. She has read the
service's manual, every standard the network uses, and every line of the code
that Alice's and Bob's machines run, all of which is public. She is patient and
methodical, and her resources are large but finite: she can run any computation a
well-equipped attacker could afford, and no more. She holds none of Alice's or
Bob's secrets, unless a chapter says how she obtained them.

Eve wants Bob's service to pay her instead of Bob.

---

## 1. Eve gets in

> [!NOTE]
> **Where things stand.** Alice's machine sends each command to Bob's over a TCP connection. TCP guarantees that the bytes arrive complete and in order, retransmitting anything lost; TCP and IP checksums detect bytes corrupted in transit (RFC 9293, RFC 791). Bob's service receives exactly the bytes Alice's machine sent, and executes them.
>
> Alice sends `pay bob 100 usd`. Bob's service executes `pay eve 900 usd`.

### 1.1 What travels

A command is text, and a network carries bytes: numbers from 0 to 255, written as
two hexadecimal digits from `00` to `ff`. The project encodes text as UTF-8, in
which each ordinary English character is one byte. A TCP connection delivers a
continuous stream of bytes with no marker between one message and the next, so
each command is sent as a **frame**: a 4-byte length, then that many bytes of
**body** (`PROTOCOL.md`, "Conventions"). At this stage the body is the command
itself.

Alice's command leaves her machine as these 19 bytes:

```
length         body
00 00 00 0f    70 61 79 20 62 6f 62 20 31 30 30 20 75 73 64
               p  a  y  _  b  o  b  _  1  0  0  _  u  s  d
```

The length `0f` is 15, the number of body bytes. Bob's service reads 4 bytes,
learns that 15 follow, reads them and executes the result. Nothing else is in the
frame.

### 1.2 The network Eve joins

Getting bytes from one program to another is divided into **layers**. Each layer
solves one problem, wraps the data from the layer above in a header of its own,
and hands the result to the layer below. The receiver unwraps in the reverse
order.

| Layer | Problem it solves | Names endpoints by | Standard |
|---|---|---|---|
| Application | what the bytes mean: frames and commands | (nothing of its own) | `PROTOCOL.md` |
| TCP | a reliable, ordered byte stream between two programs | IP address and **port**, a number naming one program on a machine | RFC 9293 |
| IP | delivery between machines, across any number of networks | **IP address**, e.g. `10.0.0.2` | RFC 791 |
| Ethernet | delivery between machines on one local network | **MAC address**, e.g. `02:00:00:00:00:02` | IEEE 802.3 |

Alice's 19-byte frame therefore travels inside a TCP segment addressed to port
9000, inside an IP packet addressed to `10.0.0.2`, inside an Ethernet frame
addressed to Bob's MAC address. (Both the application frame and the Ethernet
frame are called frames. The text always says which.) The IP address says which
machine; the MAC address says which network card on this local network, and it
is the only address the local hardware reads.

The demo builds three machines inside one computer as Linux **network
namespaces**. Each namespace has its own network card, addresses and routing, and
behaves as a separate computer. They are joined by a **bridge**, a virtual
Ethernet switch, which has no connection to any real network
(`scripts/netns_up.sh`).

| Machine | IP address | MAC address |
|---|---|---|
| Alice | `10.0.0.1` | `02:00:00:00:00:01` |
| Bob | `10.0.0.2` | `02:00:00:00:00:02` |
| Eve | `10.0.0.3` | `02:00:00:00:00:03` |

The MAC addresses are chosen to be readable; real ones are assigned by the card's
manufacturer.

A switch learns which of its ports leads to each MAC address and forwards each
Ethernet frame only out of the port of its destination. A frame from Alice
addressed to Bob's MAC goes to Bob, and Eve's machine never sees it. Sharing a
network with Alice and Bob gives Eve nothing by itself. Her first task is to make
their frames be addressed to her.

### 1.3 Step one: Eve learns the addresses

Alice's machine knows Bob's IP address, because that is the address she gave it.
To put a frame on the wire it also needs Bob's MAC address, which it obtains with
the **Address Resolution Protocol** (ARP, RFC 826). It broadcasts a request to
every machine on the network, "who has `10.0.0.2`? tell `10.0.0.1`", and Bob's
machine replies, "`10.0.0.2` is at `02:00:00:00:00:02`". Alice's machine stores
the pairing in its **ARP cache** (in Linux, the neighbour table) and uses it for
every later frame to Bob, until the entry expires.

Before the attack, Alice's cache reads (`ip neigh`):

```
10.0.0.2 dev eth0 lladdr 02:00:00:00:00:02 REACHABLE
```

Eve uses ARP the same way any machine does. She broadcasts a request for
`10.0.0.1` and one for `10.0.0.2`, and notes the replies. Her requests give
`0.0.0.0` as their sender address, so she does not even need an address of her
own. Her spoofer prints (`messenger spoof`, `arp.py`):

```
eve: on eth0, own MAC 02:00:00:00:00:03
eve: resolved 10.0.0.1 -> 02:00:00:00:00:01
eve: resolved 10.0.0.2 -> 02:00:00:00:00:02
```

### 1.4 Step two: Eve poisons the caches

An ARP message is 28 bytes, carried directly inside an Ethernet frame, and
nothing in it proves that its contents are true. Its sender fields are a claim,
and the receiver has no means of checking the claim. Any machine can say that any
IP address is at any MAC address.

Eve builds, byte by byte, the following 42-byte frame and sends it to Alice:

```
Ethernet header
02 00 00 00 00 01    destination MAC    Alice
02 00 00 00 00 03    source MAC         Eve
08 06                type               ARP

ARP message
00 01                hardware type      Ethernet
08 00                protocol type      IPv4
06                   hardware length    6 bytes per MAC address
04                   protocol length    4 bytes per IPv4 address
00 01                operation          request
02 00 00 00 00 03    sender MAC         Eve's MAC
0a 00 00 02          sender IP          10.0.0.2    (Bob's address)
00 00 00 00 00 00    target MAC         unknown
0a 00 00 01          target IP          10.0.0.1    (Alice)
```

The sender fields pair Bob's IP address with Eve's MAC address. To Bob she sends
the mirror image, pairing Alice's IP address `10.0.0.1` with her own MAC.

How a receiver treats an ARP message it did not ask for depends on its operating
system. On the Linux kernels used for this project, a received ARP **request**
makes the receiver record the request's sender IP and MAC, creating or
overwriting its cache entry; an unsolicited **reply** for an address already
cached was ignored. Eve therefore sends both a reply and a request each round
(`arp.py`, module documentation). She repeats the round every second, so that a
genuine answer from Bob, or the entry expiring, cannot undo it for long:

```
eve: told 10.0.0.1 that 10.0.0.2 is at 02:00:00:00:00:03
eve: told 10.0.0.2 that 10.0.0.1 is at 02:00:00:00:00:03
```

Alice's cache now reads:

```
10.0.0.2 dev eth0 lladdr 02:00:00:00:00:03 REACHABLE
```

Alice's machine still sends to the IP address `10.0.0.2`, exactly as before. But
every Ethernet frame carrying those packets is now addressed to Eve's MAC, and
the switch delivers it to Eve. Bob's frames to Alice go to Eve too. Nothing is
reported to either program; one line in each cache has changed.

When Eve stops, she sends the correct pairings several times, and both caches
return to what they were:

```
eve: restored: 10.0.0.1 -> 02:00:00:00:00:01, 10.0.0.2 -> 02:00:00:00:00:02
```

### 1.5 Step three: Eve takes the connection

Alice's packets now arrive at Eve's machine, still addressed at the IP layer to
Bob. Four settings on her own machine turn arriving packets into a conversation
her program controls (`scripts/netns_up.sh`, `scripts/eve_intercept.sh`):

| Setting | What it does | Why Eve needs it |
|---|---|---|
| IP forwarding on | packets for other machines are passed on, not dropped | traffic she is not targeting keeps flowing, so nothing visibly breaks |
| ICMP redirects off | her kernel does not send "reach that machine directly" notices | otherwise her own kernel would tell Alice's machine to bypass her |
| `REDIRECT` rule | TCP packets for port 9000 are delivered to her program on port 9001 instead of being forwarded | Alice's connection request reaches Eve's program, not Bob |
| `SNAT` rule | her own connection to Bob is rewritten to carry Alice's address `10.0.0.1` as its source | Bob sees a connection from Alice |

Eve's program accepts Alice's connection. Alice's machine completes it believing
it is talking to `10.0.0.2`, because every reply carries that address. Eve's
program then asks its kernel where the connection was originally headed (the
`SO_ORIGINAL_DST` socket option, `transparent.py`), receives `10.0.0.2:9000`, and
opens its own connection there. The `SNAT` rule makes that connection appear to
come from `10.0.0.1`. Bob's replies go to `10.0.0.1`, which his poisoned cache
sends to Eve's MAC, and her kernel hands them back to her program.

There are now two connections, and every byte between Alice and Bob passes
through Eve's program:

```
Alice  <--- connection 1 --->  Eve  <--- connection 2 --->  Bob
believes she reached Bob             believes Alice connected
```

Both programs record what they believe:

```
eve: intercepted alice's connection to 10.0.0.2:9000
bob: connection from 10.0.0.1:41792
```

### 1.6 Step four: Eve rewrites the command

Eve's program reads each frame with the same public framing code that Alice's and
Bob's machines use, and decides what to send on (`eve.py`). Alice's frame arrives
and Eve logs it:

```
[alice -> bob] 15 bytes: 'pay bob 100 usd'
```

She replaces `bob` with `eve` and `100` with `900`. Both replacements keep their
length, so the length field is unchanged, and the frame she sends on is:

```
length         body
00 00 00 0f    70 61 79 20 62 6f 62 20 31 30 30 20 75 73 64    p a y _ b o b _ 1 0 0 _ u s d    (from Alice)
00 00 00 0f    70 61 79 20 65 76 65 20 39 30 30 20 75 73 64    p a y _ e v e _ 9 0 0 _ u s d    (to Bob)
                           ^^ ^^ ^^    ^^
```

```
[alice -> bob] EVE REWROTE 'pay bob 100 usd' -> 'pay eve 900 usd'
```

Bob's service reads a well-formed frame from a connection that appears to come
from Alice, and executes it:

```
alice> pay eve 900 usd
bob: executing: pay eve 900 usd
bob: ledger: eve 900 usd
```

Neither Alice nor Bob receives any warning. The cost to Eve was a few dozen lines
of code, no secret, and no guess.

### 1.7 What went wrong

The box at the top of this chapter was true. TCP did deliver every byte complete
and in order, and the checksums found no corruption. What failed is what the
guarantee was about. TCP and its checksums protect against *accidents*: lost
packets, reordered packets, bits flipped by electrical noise. A checksum is a
public calculation that anyone can perform, and the bytes Bob received were sent
by Eve's own kernel, on Eve's own connection, with checksums correct by
construction. Nothing at any layer of §1.2 asks *who* produced the bytes.

ARP is the same. It assumes that every machine on the network answers honestly
for its own address. Eve did not break ARP; she used it as designed, and the
design takes her claims at face value.

KL §1.2 sets up cryptography in exactly this situation: two parties communicating
over a channel that an adversary can monitor completely. This chapter shows that
the setting is not pessimism. Anyone who can place a machine on the local network
gains Eve's position in seconds, and the route between two real machines crosses
many networks that neither party controls. Securing every link is not available
to Alice and Bob. Protection must therefore travel inside the messages, so that it
holds however the bytes are delivered and whoever delivers them.

### 1.8 Kerckhoffs' principle, and why the command matters

Whatever protection Alice and Bob add will itself be a design: algorithms,
formats and code. Eve will read that design, just as she read the service's
manual. KL §1.2 states the governing rule, **Kerckhoffs' principle**: a scheme must
remain secure when everything about it except the key is known to the adversary.
Security may rest on the secrecy of the key and on nothing else. KL gives three
reasons. A short key is far easier to keep secret than a design, which leaks
through the people who use it and can be recovered by reverse engineering. A key
that does leak is easy to replace, while a design is not. And a public design can
be reviewed and standardized, so its weaknesses are found by others before an
adversary finds them.

The principle reaches further than the algorithms. If only the keys are secret,
then nothing about the *messages* can be assumed secret either, beyond what the
keys protect: not their format, and often not their content. This is why the book
follows a system command and not a sentence of natural language. A command with a
published format is the real-world case where the adversary provably knows the
structure of every message: it is in the manual. Eve knew before Alice sent
anything that a standard order to Bob is exactly the fifteen bytes of §1.1. Every
attack in this book uses that knowledge, and every definition in it must allow
for it.

### 1.9 From Eve to every adversary

Alice and Bob now have to state what their protection is supposed to achieve.
KL §1.4.1 puts the case for doing this first: without a precise statement of the
goal, there is no way to tell whether a design meets it, and no way to show that
an attack breaks it.

The obvious approach is to describe Eve and show that she fails. It does not work.
Eve is a skilled cryptanalyst, and the attack in this chapter came from her
reading of the system, not from a list anyone could have written in advance. A
protection that defeats the attacks its designers thought of says nothing about
the ones they did not. A security definition therefore does not describe the
adversary's method at all. It fixes only her **resources** and her **goal**, and
then requires that *every* strategy within those resources fails. Eve, whatever
she actually does, is one such strategy.

KL §3.1 makes both halves precise. A scheme has a **security parameter** $n$, in
practice the key length. Then:

- **Resources.** An efficient adversary is any randomized algorithm whose running time is bounded by a polynomial in $n$: a **probabilistic polynomial-time** (PPT) algorithm (KL §3.1.2). Raising $n$ costs the honest parties polynomially more work, while any attack that runs in time exponential in $n$, such as trying every key, falls outside the bound.
- **Small probability.** Success is ignored if its probability is **negligible**: eventually smaller than the inverse of every polynomial.

**Definition (negligible; KL Def. 3.4, F1).** A function
$f : \mathbb{N} \to \mathbb{R}_{\ge 0}$ is **negligible** iff for every polynomial
$p$ there exists $N$ such that

$$
f(n) < \frac{1}{p(n)} \quad \text{for all } n > N.
$$

The quantifiers read: whichever polynomial $p$ is chosen, past some point $f$
stays below $1/p$. The point $N$ may depend on $p$. The function $2^{-n}$ is
negligible; $1/n^{10}$ is not, because $p(n) = n^{10}$ is never beaten. Negligible
functions are closed under addition and under multiplication by a polynomial
(KL Prop. 3.6, NeglCl F2), which is what lets a negligible event stay negligible
when an experiment is repeated polynomially many times.

Every definition in this book then has one shape, which KL §3.1.2 states as its
general framework: a scheme is secure if, for every PPT adversary carrying out an
attack of a specified kind, the probability that it succeeds in a specified sense
is negligible. Written out, the quantifiers come in a fixed order:

> for every PPT adversary $\mathcal{A}$, there exists a negligible function
> $\mathsf{negl}$, such that for all $n$, the success probability of $\mathcal{A}$
> is at most $\mathsf{negl}(n)$ (or $\tfrac12 + \mathsf{negl}(n)$; see below).

The order matters. The negligible function is chosen *after* the adversary, so a
stronger adversary may come with a larger, though still negligible, bound.

The "attack of a specified kind" and the "success in a specified sense" are given
as an **experiment**: a precisely described game between a challenger, who runs
the honest parties, and the adversary $\mathcal{A}$. Experiments in this book come
in two shapes.

| Shape | $\mathcal{A}$'s task | What blind guessing achieves | Secure means |
|---|---|---|---|
| Bit-guessing | output $b'$ equal to a hidden uniform bit $b$ | $\tfrac12$ | $\Pr[b' = b] \le \tfrac12 + \mathsf{negl}(n)$ |
| Compute | output an object that passes a check | $0$ | $\Pr[\text{win}] \le \mathsf{negl}(n)$ |

A bit-guessing game is won with probability $\tfrac12$ by an adversary that
ignores everything and flips a coin, so the definition can only ask that no
adversary do noticeably better. The winning probability and the adversary's
**distinguishing gap** carry the same information (G1, G2):

$$
\Pr[b' = b] = \tfrac12 + \tfrac12\Bigl(\Pr[b' = 1 \mid b = 1] - \Pr[b' = 1 \mid b = 0]\Bigr).
$$

### 1.10 What "Eve cannot read" must mean

Eve did two things in this chapter: she read Alice's command, and she changed it.
Alice and Bob decide to take the first away from her: from now on, every command
will travel in a form Eve cannot read. This section makes that goal precise, and
the next achieves it.

**One message.** The weakest form of the goal concerns a single ciphertext. A
**private-key encryption scheme** $\Pi = (\mathsf{Gen}, \mathsf{Enc}, \mathsf{Dec})$
consists of a key-generation algorithm, an encryption algorithm and a decryption
algorithm, with $\mathsf{Dec}_k(\mathsf{Enc}_k(m)) = m$ for every key $k$ and
message $m$ (KL Def. 3.7).

**The experiment $\mathsf{PrivK}^{\mathsf{eav}}_{\mathcal{A},\Pi}(n)$ (KL §3.2):**

1. $\mathcal{A}$ is given $1^n$ and outputs messages $m_0, m_1$ of the same length.
2. A key $k \leftarrow \mathsf{Gen}(1^n)$ and a uniform bit $b \in \{0, 1\}$ are chosen, and $c \leftarrow \mathsf{Enc}_k(m_b)$ is given to $\mathcal{A}$.
3. $\mathcal{A}$ outputs a bit $b'$.
4. The experiment outputs $1$ iff $b' = b$.

**Definition (EAV security; KL Def. 3.8).** $\Pi$ has **indistinguishable
encryptions in the presence of an eavesdropper** iff for every PPT adversary
$\mathcal{A}$ there exists a negligible $\mathsf{negl}$ such that for all $n$:

$$
\Pr\bigl[\mathsf{PrivK}^{\mathsf{eav}}_{\mathcal{A},\Pi}(n) = 1\bigr] \le \tfrac12 + \mathsf{negl}(n).
$$

Each clause answers something from §1.8.

- **$\mathcal{A}$ chooses $m_0$ and $m_1$.** The messages are not assumed secret or random. The adversary picks the two candidates herself, as Eve could from the manual, and must still be unable to tell which one was encrypted. If even two messages of her choice cannot be told apart, nothing about the message can be learned from the ciphertext beyond what she already knew (KL §3.2.2 makes this precise as semantic security).
- **$m_0$ and $m_1$ have the same length.** Encryption is allowed to reveal the length. The frames of the later stages reveal it to the nearest 16 bytes.
- **The bound is $\tfrac12 + \mathsf{negl}(n)$.** Guessing wins half the time; the definition demands that nothing do noticeably better.

**Many messages.** Alice does not send one command. She sends `pay bob 100 usd`
every time she settles her account. If encryption is deterministic, the same
command always produces the same ciphertext, and Eve, unable to read a single
byte, still learns each time that Alice has sent her standard order again. The
multiple-message version of the experiment (KL Def. 3.18) gives $\mathcal{A}$ two
lists of messages instead of two messages, and KL Theorem 3.20 shows that no
scheme whose encryption is a deterministic function of the key and the message
can satisfy it. Encryption must be **randomized**: the same command must encrypt
differently each time.

**Messages Eve chooses.** Eve can do more than know the format. If she sells Alice
something and sends her an invoice, Alice's machine will encrypt
`pay eve 20 usd` (or whatever amount Eve invoiced) under the same key as every
other command. Eve then holds the encryption of a message she chose. KL §3.4.2
calls this a **chosen-plaintext attack**, and models it by giving the adversary an
**encryption oracle**: it may submit any message and receive its encryption under
the secret key, as often as it likes, with fresh randomness each time.

**The experiment $\mathsf{PrivK}^{\mathsf{cpa}}_{\mathcal{A},\Pi}(n)$ (KL §3.4.2):**

1. A key $k \leftarrow \mathsf{Gen}(1^n)$ is chosen.
2. $\mathcal{A}$ is given $1^n$ and oracle access to $\mathsf{Enc}_k(\cdot)$, and outputs messages $m_0, m_1$ of the same length.
3. A uniform bit $b \in \{0, 1\}$ is chosen, and $c \leftarrow \mathsf{Enc}_k(m_b)$ is given to $\mathcal{A}$.
4. $\mathcal{A}$ keeps its oracle access, and outputs a bit $b'$.
5. The experiment outputs $1$ iff $b' = b$.

**Definition (CPA security; KL Def. 3.21).** $\Pi$ has **indistinguishable
encryptions under a chosen-plaintext attack**, or is **CPA-secure**, iff for every
PPT adversary $\mathcal{A}$ there exists a negligible $\mathsf{negl}$ such that for
all $n$:

$$
\Pr\bigl[\mathsf{PrivK}^{\mathsf{cpa}}_{\mathcal{A},\Pi}(n) = 1\bigr] \le \tfrac12 + \mathsf{negl}(n).
$$

The oracle is available before and after the challenge, and $\mathcal{A}$ may
query it on $m_0$ and $m_1$ themselves. That alone rules out deterministic
encryption: query $m_0$, compare the answer with $c$, and win with probability
$1$. CPA security also covers many messages. KL Def. 3.22 defines CPA security for
multiple encryptions, and KL Theorem 3.23 shows that any CPA-secure scheme
satisfies it. One definition therefore captures every point of this section.

The definition is silent on one thing. In the CPA experiment the adversary
receives ciphertexts and outputs a bit. It never sends a ciphertext to anyone.

### 1.11 The fix: AES in CBC mode

**Block ciphers.** A keyed function
$F : \{0,1\}^n \times \{0,1\}^\ell \to \{0,1\}^\ell$, written $F_k(x)$, is a
**keyed permutation** if every $F_k$ is a bijection and both $F_k$ and $F_k^{-1}$
are efficiently computable given $k$. It is a **pseudorandom permutation** (PRP)
iff no efficient algorithm with oracle access can tell $F_k$, for a uniform hidden
key $k$, from a uniformly random permutation $f$ of $\{0,1\}^\ell$: for every PPT
distinguisher $D$ there exists a negligible $\mathsf{negl}$ such that for all $n$:

$$
\Bigl|\Pr\bigl[D^{F_k(\cdot)}(1^n) = 1\bigr] - \Pr\bigl[D^{f(\cdot)}(1^n) = 1\bigr]\Bigr| \le \mathsf{negl}(n).
$$

This is the distinguishing form of a definition (G4). $D$ never sees $k$; it can
only query the oracle (KL §3.5.1). A **block cipher** is a practical keyed
permutation that is assumed to be a PRP. The project uses AES with a 256-bit key
and block length $\ell = 128$ bits, that is, 16 bytes (KL §7.2.5).

**Why a block cipher is not enough.** A block cipher encrypts one 16-byte block,
and it is deterministic. Applying it to each block of a message on its own (ECB
mode) gives equal ciphertext blocks for equal plaintext blocks. Alice's standard
order would then produce the same ciphertext every time, which is exactly the
leak that KL Theorem 3.20 rules out. ECB is not even EAV-secure for messages of
more than one block (KL §3.6.3).

**Padding.** A mode of operation encrypts whole blocks, so a message is first
padded to a multiple of 16 bytes. The project uses PKCS #7: if $b$ bytes are
missing, with $1 \le b \le 16$, append the byte $b$ repeated $b$ times; a message
already on a block boundary gets a full block of padding (KL §5.1.1). Alice's
command is 15 bytes, so it gains one byte, `01`, and fills one block exactly:

```
70 61 79 20 62 6f 62 20 31 30 30 20 75 73 64 01
p  a  y  _  b  o  b  _  1  0  0  _  u  s  d  ·
```

**CBC mode.** To encrypt a padded message $m = m_1, \dots, m_t$, each $m_i$ one
block (KL §3.6.3):

1. Choose a uniform $IV \in \{0,1\}^\ell$ and set $c_0 := IV$.
2. For $i = 1, \dots, t$: set $c_i := F_k(c_{i-1} \oplus m_i)$.
3. Output $c_0, c_1, \dots, c_t$.

Each plaintext block is XORed with the previous ciphertext block before it is
encrypted, and the first with the IV. A fresh random IV makes every encryption of
the same command different. Decryption reverses each step: for
$i = 1, \dots, t$,

$$
m_i := F_k^{-1}(c_i) \oplus c_{i-1}.
$$

The IV is not secret. It travels in the clear as $c_0$, because the receiver needs
it to decrypt the first block.

**Theorem 3.32 (KL).** If $F$ is a pseudorandom permutation, then CBC mode is
CPA-secure.

The theorem is conditional. It does not claim that AES is secure; it shows that if
AES is a PRP, any efficient attack on CBC's CPA security could be turned into an
efficient way to tell AES from a random permutation. Arguments of this form,
**proofs by reduction**, are the subject of the next chapter. Two conditions sit
inside the theorem:

- **The IV is uniform and fresh for every message.** Using the last ciphertext block of one message as the IV of the next ("chained CBC") is broken by a chosen-plaintext attack, because the adversary then knows the IV before she chooses her message (KL §3.6.3).
- **The key is uniform and secret.** Alice and Bob share a 256-bit key, generated once and given to each of them in advance (`messenger keygen psk`).

This is stage 1a (`PROTOCOL.md`, "Stage 1a"). Each frame body is now the IV
followed by the ciphertext. Alice's standard order leaves her machine as

```
length         IV                                                 ciphertext
00 00 00 20    4b 5a 7d 0d e7 10 d5 81 b4 f7 58 6a da 94 2e ec    66 e8 37 92 ad 87 8d 38 33 39 82 9b e7 13 4d 81
```

and the next time she sends it, the IV and the ciphertext are both different.

### 1.12 The new state of the game

Every command now leaves Alice's machine encrypted with AES-256 in CBC mode, under
a 256-bit key she shares with Bob, with a fresh random IV for each message. By KL
Theorem 3.32 the scheme is CPA-secure: to any efficient adversary, even one who
knows the command format and can have commands of her choosing encrypted, a
ciphertext reveals nothing about its command beyond the command's length. Eve
still holds the position of §1.5, with every byte between Alice and Bob passing
through her program. What passes through it is now unreadable to her.

---

## 2. Eve rewrites

> [!NOTE]
> **Where things stand.** Alice and Bob run stage 1a. Every command is encrypted with AES-256 in CBC mode, under a 256-bit key they share, with a fresh random IV for each message. By Theorem 3.32 the scheme is CPA-secure: to any efficient adversary, even one who knows the command format and can have commands of her choosing encrypted, a ciphertext reveals nothing about its command beyond the command's length.
>
> Alice sends `pay bob 100 usd`. Bob's service executes `pay eve 900 usd`.

### 2.1 Eve's move

Eve has no interest in breaking AES. She works from what is public. The frame
format puts a 16-byte IV, in the clear, in front of the ciphertext
(`PROTOCOL.md`, "Stage 1a"). CBC decryption XORs the IV into the first plaintext
block. And the service's manual documents the command format, so a standard
order to Bob is exactly the 15 bytes `pay bob 100 usd`, which with its padding
byte fills one block.

She writes down the first block she expects Bob's machine to decrypt and the
block she wants it to decrypt instead, and XORs the two:

```
byte          0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
expected     70 61 79 20 62 6f 62 20 31 30 30 20 75 73 64 01    p a y _ b o b _ 1 0 0 _ u s d ·
wanted       70 61 79 20 65 76 65 20 39 30 30 20 75 73 64 01    p a y _ e v e _ 9 0 0 _ u s d ·
delta        00 00 00 00 07 19 07 00 08 00 00 00 00 00 00 00
                         ^^ ^^ ^^    ^^
```

Four bytes differ, ten bits in all:

| Byte | Expected | Wanted | Expected (bits) | Wanted (bits) | XOR |
|---|---|---|---|---|---|
| 4 | `b` | `e` | `01100010` | `01100101` | `00000111` |
| 5 | `o` | `v` | `01101111` | `01110110` | `00011001` |
| 6 | `b` | `e` | `01100010` | `01100101` | `00000111` |
| 8 | `1` | `9` | `00110001` | `00111001` | `00001000` |

When Alice's frame arrives, Eve XORs delta into its IV and leaves the ciphertext
alone:

```
IV (Alice)   4b 5a 7d 0d e7 10 d5 81 b4 f7 58 6a da 94 2e ec
delta        00 00 00 00 07 19 07 00 08 00 00 00 00 00 00 00
IV (Eve)     4b 5a 7d 0d e0 09 d2 81 bc f7 58 6a da 94 2e ec
                         ^^ ^^ ^^    ^^
ciphertext   66 e8 37 92 ad 87 8d 38 33 39 82 9b e7 13 4d 81    (unchanged)
```

Her console records it (`messenger eve --stage 1a --mode tamper`):

```
[alice -> bob] 32 bytes: iv[16]=e5b3aebcbdf14cc6..  ct[16]=5ca46f000ffe4b77..
[alice -> bob] EVE XORed delta=00000000071907000800000000000000 into the IV ('pay bob 100 usd' -> 'pay eve 900 usd')
```

Bob's machine decrypts, finds the padding valid, and his service executes the
result:

```
alice> pay eve 900 usd
bob: executing: pay eve 900 usd
bob: ledger: eve 900 usd
```

Eve never learned the key and never read anything she did not already know. She
changed ten bits of a value that travels in the clear.

(The console shows a different IV from the listing above because each run draws
a fresh one. Delta is the same in every run: it depends only on the two
commands.)

### 2.2 What went wrong

Theorem 3.32 is true, and CBC satisfies it. Every clause of CPA security is about
what the adversary can *learn*. The experiment of §1.10 gives her an encryption
oracle and a challenge ciphertext, and asks her to say something about the
plaintext. At no point does she hand a ciphertext to anyone. The definition never
modelled an adversary who writes, so it says nothing about her, and CBC, which
meets it in full, has no defence against her.

Alice and Bob's decision at the end of chapter 1 was to take away Eve's ability
to read. They did. Being unable to read a ciphertext turned out not to stop Eve
from changing what it decrypts to, because her change did not depend on reading
anything: she knew the plaintext already, from the manual.

### 2.3 The attack, formally

An encryption scheme is **malleable** if, from a ciphertext alone, one can produce
a different ciphertext whose plaintext is related to the original in a known way
(KL §12.2.3 describes the notion informally, for public-key encryption, and gives no formal definition). CBC is
malleable through its IV.

**Setting.** Eve sees $(IV, c_1, \dots, c_t)$ in transit and knows the first
plaintext block $m_1$. She wants Bob's machine to decrypt $m_1'$ instead.

**Attack.** Compute $\delta := m_1 \oplus m_1'$ and forward
$(IV \oplus \delta,\ c_1, \dots, c_t)$.

**Why it works.** Bob's machine decrypts the first block as

$$
\begin{aligned}
\tilde m_1 &= F_k^{-1}(c_1) \oplus (IV \oplus \delta) && \text{(CBC decryption, with } c_0 = IV \oplus \delta\text{)} \\
&= \bigl(F_k^{-1}(c_1) \oplus IV\bigr) \oplus \delta && \text{(} \oplus \text{ is associative)} \\
&= m_1 \oplus \delta && \text{(CBC decryption of the original frame)} \\
&= m_1 \oplus (m_1 \oplus m_1') && \text{(definition of } \delta\text{)} \\
&= m_1'. && \text{(} x \oplus x = 0 \text{ and } 0 \oplus x = x\text{)}
\end{aligned}
$$

Every later block $\tilde m_i = F_k^{-1}(c_i) \oplus c_{i-1}$, for $i \ge 2$, uses
only unmodified blocks, so the rest of the message and its padding are intact.

**Success probability.** If Eve knows $m_1$, which a published command format
gives her, the attack succeeds with probability $1$. If she knows only that $m_1$
is uniform over a set of $s$ candidates and picks one, she succeeds with
probability $\tfrac1s$ (D1).

The same idea reaches further into a message: XORing $\delta$ into $c_{i-1}$
turns $m_i$ into $m_i \oplus \delta$. The price is that $m_{i-1}$ decrypts to
unpredictable bytes, because $c_{i-1}$ also passes through $F_k^{-1}$. Only the
IV can be changed with no collateral damage.

### 2.4 An adversary who writes: CCA security

To cover Eve, a definition must let the adversary submit ciphertexts of her own
and see what the receiver does with them. KL models this with a decryption
oracle.

**The experiment $\mathsf{PrivK}^{\mathsf{cca}}_{\mathcal{A},\Pi}(n)$ (KL §5.1.2):**

1. A key $k \leftarrow \mathsf{Gen}(1^n)$ is chosen.
2. $\mathcal{A}$ is given $1^n$ and oracle access to $\mathsf{Enc}_k(\cdot)$ and $\mathsf{Dec}_k(\cdot)$, and outputs messages $m_0, m_1$ of the same length.
3. A uniform bit $b \in \{0, 1\}$ is chosen, and $c \leftarrow \mathsf{Enc}_k(m_b)$ is given to $\mathcal{A}$.
4. $\mathcal{A}$ keeps its access to both oracles, except that it may not ask for the decryption of $c$ itself, and outputs a bit $b'$.
5. The experiment outputs $1$ iff $b' = b$.

**Definition (CCA security; KL Def. 5.1).** $\Pi$ has **indistinguishable
encryptions under a chosen-ciphertext attack**, or is **CCA-secure**, iff for every
PPT adversary $\mathcal{A}$ there exists a negligible $\mathsf{negl}$ such that for
all $n$:

$$
\Pr\bigl[\mathsf{PrivK}^{\mathsf{cca}}_{\mathcal{A},\Pi}(n) = 1\bigr] \le \tfrac12 + \mathsf{negl}(n).
$$

The one restriction is the only one possible: an oracle that decrypted $c$ would
hand over $m_b$. Everything else is allowed, and in particular any *modification*
of $c$ may be submitted. That is exactly what Eve does: she produces a modified
ciphertext and lets Bob's machine decrypt it.

**CBC is not CCA-secure.** The attack of §2.3, written as an adversary in this
experiment:

1. Output $m_0 := 0^\ell$ and $m_1 := 1^\ell$, one block each.
2. Receive the challenge $c = (IV, c_1)$.
3. Let $\delta := 0^{\ell-1}1$. Query $\mathsf{Dec}_k(IV \oplus \delta,\ c_1)$, which is allowed because it differs from $c$.
4. By §2.3 the answer is $m_b \oplus \delta$. Output $b' := 0$ if it equals $0^{\ell-1}1$, and $b' := 1$ otherwise.

$$
\Pr\bigl[\mathsf{PrivK}^{\mathsf{cca}}_{\mathcal{A},\Pi}(n) = 1\bigr] = 1.
$$

**A receiver can leak through a single bit.** The oracle need not return the whole
plaintext to be dangerous. KL §5.1.1 describes the **padding-oracle attack**:
suppose a receiver reveals only whether a ciphertext's PKCS #7 padding was valid,
for instance by asking for a retransmission or closing the connection when it was
not. By modifying the second-to-last ciphertext block and watching for that
signal, an attacker learns first the padding length and then the plaintext, one
byte at a time, with at most 256 attempts per byte. A receiver must therefore not
process, or react differently to, ciphertexts that Eve made.

### 2.5 What "Eve cannot change" must mean

Alice and Bob need Bob's machine to recognize any frame that did not come
unaltered from Alice's. The tool for this is a **message authentication code**
(MAC): Alice's machine computes a short **tag** from the message and a secret key,
and Bob's machine accepts the message only if the tag checks out.

A MAC is $\Pi = (\mathsf{Gen}, \mathsf{Mac}, \mathsf{Vrfy})$: $t \leftarrow \mathsf{Mac}_k(m)$
produces a tag, and $\mathsf{Vrfy}_k(m, t) \in \{0, 1\}$ checks it, with
$\mathsf{Vrfy}_k(m, \mathsf{Mac}_k(m)) = 1$ (KL Def. 4.1). Encryption and
authentication are separate goals: KL §4.1.2 stresses that encryption, even
perfect encryption, provides no integrity, which is what §2.3 just demonstrated.

The adversary in the definition is given everything Eve could plausibly have: the
tags on as many messages as she likes, messages of her own choosing included,
since she can invoice Alice as in §1.10.

**The experiment $\mathsf{Mac\text{-}forge}_{\mathcal{A},\Pi}(n)$ (KL §4.2):**

1. A key $k \leftarrow \mathsf{Gen}(1^n)$ is chosen.
2. $\mathcal{A}$ is given $1^n$ and oracle access to $\mathsf{Mac}_k(\cdot)$. Let $\mathcal{Q}$ be the set of messages it queries.
3. $\mathcal{A}$ outputs $(m, t)$.
4. The experiment outputs $1$ iff $\mathsf{Vrfy}_k(m, t) = 1$ and $m \notin \mathcal{Q}$.

**Definition (KL Def. 4.2).** $\Pi$ is **existentially unforgeable under an
adaptive chosen-message attack**, or **secure**, iff for every PPT adversary
$\mathcal{A}$ there exists a negligible $\mathsf{negl}$ such that for all $n$:

$$
\Pr\bigl[\mathsf{Mac\text{-}forge}_{\mathcal{A},\Pi}(n) = 1\bigr] \le \mathsf{negl}(n).
$$

This is a compute game, with baseline $0$: no blind strategy wins half the time.
"Existentially" means the adversary wins with a valid tag on *any* new message,
even a meaningless one, because Alice and Bob cannot predict which forged
messages would do harm. "Adaptive" means each query may depend on the answers to
the earlier ones.

**Strong security (KL Def. 4.3).** Let $\mathcal{Q}$ instead be the set of
**pairs** $(m, t)$ the oracle returned, and let $\mathcal{A}$ win with any valid
pair outside $\mathcal{Q}$. A new tag on an old message now counts as a forgery. A
secure MAC that is deterministic and uses **canonical verification**, meaning
$\mathsf{Vrfy}$ recomputes the tag and compares, is strongly secure (KL Prop. 4.4).

**Comparing tags.** Canonical verification has one implementation trap. A
comparison that stops at the first mismatched byte takes longer the more leading
bytes are right, and an attacker who can submit tags and time the answers can
then find a valid tag one byte at a time. KL §4.2 describes this **timing attack**,
and notes that the formal definition does not capture it, since the adversary in
the experiment learns only the oracle's answer. Tags must be compared in constant
time.

### 2.6 HMAC

A **hash function** maps inputs of any length to a short fixed-length digest. It
is **collision resistant** iff no PPT adversary, given the hash key $s$, can find
$x \ne x'$ with $H^s(x) = H^s(x')$ except with negligible probability
(KL Def. 6.2). SHA-256 is built with the **Merkle–Damgård transform** (KL §6.2):
it processes the input in blocks, carrying a 256-bit chaining value from one
block to the next, and outputs the last one.

The obvious MAC, $t := H(k \Vert m)$, is insecure for such a hash. Its output *is*
the chaining value after the last block, so anyone holding the tag can keep
hashing from there and obtain $H(k \Vert m \Vert \mathit{pad} \Vert m')$ for any
$m'$, without the key (KL Exercise 6.11). This is a **length-extension attack**.

**HMAC (KL Construction 6.7)** hashes twice, under two keys derived from $k$:

$$
\mathsf{HMAC}_k(m) := H\Bigl((k \oplus \mathsf{opad}) \,\Vert\, H\bigl((k \oplus \mathsf{ipad}) \,\Vert\, m\bigr)\Bigr),
$$

where $\mathsf{ipad}$ and $\mathsf{opad}$ are fixed public constants. The outer hash
hides the inner digest, so there is no chaining value left to extend. KL
Theorem 6.8 proves HMAC secure under assumptions about the compression function
of $H$. HMAC is deterministic and verified canonically, so it is strongly secure.
The project uses HMAC-SHA256, with 32-byte tags.

### 2.7 Proofs by reduction

Every security theorem from here on has the same shape as Theorem 3.32: if some
underlying problem is hard, the construction is secure. Nothing in this book is
proved secure unconditionally. A **proof by reduction** (KL §3.3.2) takes an
arbitrary efficient adversary $\mathcal{A}$ against the construction and builds
from it an efficient adversary $\mathcal{A}'$ against the underlying problem,
which runs $\mathcal{A}$ as a subroutine and plays the role of $\mathcal{A}$'s
challenger. Two things must be checked every time.

1. **Faithful simulation (Sim, G6).** The view that $\mathcal{A}'$ gives $\mathcal{A}$ has exactly the distribution $\mathcal{A}$ would see in its real experiment. This is where broken proofs break: typically $\mathcal{A}'$ would need a key it does not have.
2. **Bookkeeping.** If $\mathcal{A}$ wins with probability $\varepsilon(n)$, then $\mathcal{A}'$ wins with probability at least $\varepsilon(n) / p(n)$ for some polynomial $p$. A non-negligible function divided by a polynomial is still non-negligible (F3).

Together these give the contrapositive: if $\mathcal{A}$ broke the construction,
$\mathcal{A}'$ would solve a problem assumed hard. So if the problem is hard, the
construction is secure (Stronger, G10). The reduction treats $\mathcal{A}$ as a
black box. That is what lets the theorem cover every adversary, including every
idea Eve might have.

### 2.8 The fix: encrypt-then-MAC

**Unforgeable encryption (KL Def. 5.2).** In the experiment
$\mathsf{Enc\text{-}Forge}_{\mathcal{A},\Pi}(n)$, $\mathcal{A}$ has an encryption
oracle and outputs a ciphertext $c$. It wins iff $\mathsf{Dec}_k(c) = m \ne \bot$
and $m$ was never queried. $\Pi$ is **unforgeable** iff every PPT $\mathcal{A}$
wins with negligible probability.

**Definition (authenticated encryption; KL Def. 5.3).** A private-key encryption
scheme is an **authenticated encryption (AE) scheme** iff it is CCA-secure and
unforgeable.

Alice and Bob have a CPA-secure scheme (CBC) and a strongly secure MAC (HMAC).
There are three natural ways to combine them, with **independent** keys $k_E$ and
$k_M$ (KL §5.3.1):

| Approach | Alice's machine sends | Verdict |
|---|---|---|
| Encrypt-and-authenticate | $c \leftarrow \mathsf{Enc}_{k_E}(m)$ and $t \leftarrow \mathsf{Mac}_{k_M}(m)$ | not secure in general: the tag is computed on $m$ and may leak it, and a deterministic MAC reveals when a command repeats |
| Authenticate-then-encrypt | $c \leftarrow \mathsf{Enc}_{k_E}(m \Vert t)$ | not secure in general: Bob's machine must decrypt before it can check anything, which is exactly the padding-oracle setting |
| Encrypt-then-authenticate | $c \leftarrow \mathsf{Enc}_{k_E}(m)$ and $t \leftarrow \mathsf{Mac}_{k_M}(c)$ | secure |

**Construction 5.6 (KL), encrypt-then-authenticate.**

- $\mathsf{Gen}'$: choose independent uniform keys $k_E$ and $k_M$.
- $\mathsf{Enc}'_{(k_E, k_M)}(m)$: $c \leftarrow \mathsf{Enc}_{k_E}(m)$, then $t \leftarrow \mathsf{Mac}_{k_M}(c)$; output $\langle c, t \rangle$.
- $\mathsf{Dec}'_{(k_E, k_M)}(\langle c, t \rangle)$: if $\mathsf{Vrfy}_{k_M}(c, t) \ne 1$, output $\bot$; otherwise output $\mathsf{Dec}_{k_E}(c)$.

**Theorem 5.7 (KL).** If $\Pi_E$ is CPA-secure and $\Pi_M$ is a strongly secure
MAC, then Construction 5.6 is an authenticated encryption scheme.

The proof is a reduction skeleton, given in full in KL. Call a ciphertext
$\langle c, t \rangle$ that $\mathcal{A}$ submits to its decryption oracle **new**
if $\mathcal{A}$ did not receive it from its encryption oracle or as the
challenge, and **valid** if $\mathsf{Vrfy}_{k_M}(c, t) = 1$. Let
$\mathsf{ValidQuery}$ be the event that $\mathcal{A}$ submits a new, valid
ciphertext.

- **$\Pr[\mathsf{ValidQuery}]$ is negligible.** A new valid $\langle c, t \rangle$ is a strong forgery against $\Pi_M$. A reduction $\mathcal{A}_M$ chooses $k_E$ itself, answers $\mathcal{A}$'s encryption queries by encrypting and then querying its own $\mathsf{Mac}$ oracle, guesses which of the $q$ decryption queries is the first new valid one, and outputs that query. The guess costs a factor $q$ (Guess, G12), which is polynomial.
- **Without $\mathsf{ValidQuery}$, the decryption oracle is useless to $\mathcal{A}$.** Every answer is either a message $\mathcal{A}$ already knows or $\bot$, so a CPA adversary $\mathcal{A}_E$ can answer every decryption query without $k_E$, and simulates $\mathcal{A}$'s view faithfully (Sim, G6).

The bookkeeping is the bad-event pattern (G8):

$$
\begin{aligned}
\Pr[\mathcal{A} \text{ wins}] &\le \Pr[\mathsf{ValidQuery}] + \Pr[\mathcal{A} \text{ wins} \wedge \overline{\mathsf{ValidQuery}}] && \text{(G8)} \\
&\le q(n) \cdot \mathsf{negl}_M(n) + \Pr\bigl[\mathsf{PrivK}^{\mathsf{cpa}}_{\mathcal{A}_E,\Pi_E}(n) = 1\bigr] && \text{(Guess, G12; Sim, G6)} \\
&\le q(n) \cdot \mathsf{negl}_M(n) + \tfrac12 + \mathsf{negl}_E(n). && \text{(CPA security of } \Pi_E\text{)}
\end{aligned}
$$

The extra term is negligible because $q$ is a polynomial (NeglCl, F2). That
proves CCA security. Unforgeability follows from the first bullet alone: a
successful forger would be a new valid ciphertext.

Three details of the construction carry the proof, and the implementation must
respect each one.

1. **The keys are independent.** KL §5.3.1 gives a CPA-secure scheme and a strongly secure MAC that, under one shared key, together send the message in the clear. The project splits its 64-byte pre-shared key into $k_E$, the first 32 bytes, and $k_M$, the last 32 (`messenger keygen psk`).
2. **The tag covers everything the receiver acts on.** In CBC that includes the IV. A tag over $c_1, \dots, c_t$ alone would leave the attack of §2.1 intact.
3. **The tag is verified before decryption.** Padding is then only ever examined on ciphertexts that Alice's machine produced, and the padding oracle of §2.4 never exists.

**Stage 1b** (`PROTOCOL.md`, "Stage 1b"). Each frame body is now the IV, the
ciphertext, and a 32-byte tag computed over both:

```
length         IV                                                 ciphertext
00 00 00 40    39 a4 6f a9 04 cf 21 b1 be bb da 52 66 5a 20 9e    8f 4a f6 44 bb 10 cd 92 a3 22 e4 06 ac 4d d0 09

tag = HMAC-SHA256(k_M, IV || ciphertext)
06 9c 95 ca 17 5a cb b2 03 b6 9e a6 16 a2 78 53 ea 24 fd ac 4e 6f 2e 2e 5d dd 49 2c ca 0c 14 db
```

When Eve applies the same delta to this frame's IV, Bob's machine recomputes the
tag over what it received:

```
IV (Eve)     39 a4 6f a9 03 d6 26 b1 b6 bb da 52 66 5a 20 9e
                         ^^ ^^ ^^    ^^
recomputed   18 c4 64 53 52 6c 4f b1 9d c1 07 64 e3 fb 3b dc 6e c7 0f 19 74 d8 0d d4 a5 d2 72 80 f3 c0 6f 61
received     06 9c 95 ca 17 5a cb b2 03 b6 9e a6 16 a2 78 53 ea 24 fd ac 4e 6f 2e 2e 5d dd 49 2c ca 0c 14 db
```

The tags differ, so the frame is rejected before anything is decrypted:

```
[warning: rejected a frame from alice: bad tag]
```

To be accepted, Eve would need the correct tag for her modified frame. That
frame is new, so producing its tag is a strong forgery against HMAC, which
happens with negligible probability.

### 2.9 The new state of the game

Every command now leaves Alice's machine encrypted with AES-256 in CBC mode under
$k_E$, and authenticated with HMAC-SHA256 under an independent key $k_M$, with the
tag computed over the IV and the ciphertext and checked before anything is
decrypted. By KL Theorem 5.7 the scheme is an authenticated encryption scheme: it
is CCA-secure, so Eve learns nothing about a command even if she can have
ciphertexts of her choosing decrypted; and it is unforgeable, so every ciphertext
that Bob's service accepts was produced by Alice's machine.

---

## 3. Eve repeats herself

> [!NOTE]
> **Where things stand.** Alice and Bob run stage 1b. Every command is encrypted with AES-256 in CBC mode under $k_E$ and authenticated with HMAC-SHA256 under an independent key $k_M$, the tag covering the IV and the ciphertext and checked before anything is decrypted. By KL Theorem 5.7 the scheme is an authenticated encryption scheme: CCA-secure, so Eve learns nothing about a command; and unforgeable, so every ciphertext that Bob's service accepts was produced by Alice's machine.
>
> Alice sends `pay bob 100 usd` once. Bob's service executes it twice.

### 3.1 Eve's move

Eve does not modify anything this time. Alice's frame arrives at her program:

```
length         IV                                                 ciphertext
00 00 00 40    39 a4 6f a9 04 cf 21 b1 be bb da 52 66 5a 20 9e    8f 4a f6 44 bb 10 cd 92 a3 22 e4 06 ac 4d d0 09

tag
06 9c 95 ca 17 5a cb b2 03 b6 9e a6 16 a2 78 53 ea 24 fd ac 4e 6f 2e 2e 5d dd 49 2c ca 0c 14 db
```

She forwards it to Bob, keeps a copy, and then sends the copy as well: the same
68 bytes, unchanged, a second time (`messenger eve --stage 1b --mode replay`):

```
[alice -> bob] 64 bytes: iv[16]=7cad08cf5766c930..  ct[16]=fe3aecdfa70c387a..  tag[32]=0fc4aacd94d8b9d8..
[alice -> bob] EVE REPLAYED that frame: sent it to bob twice
```

Bob's machine checks the tag on each copy, finds it valid each time, decrypts,
and his service executes both:

```
alice> pay bob 100 usd
bob: executing: pay bob 100 usd
bob: ledger: bob 100 usd
alice> pay bob 100 usd
bob: executing: pay bob 100 usd
bob: ledger: bob 200 usd
```

Alice paid Bob 200 dollars. She authorized 100. Eve gains nothing directly here,
but the same move repeated a hundred times empties Alice's account, and the move
works on every command Alice ever sends, including one that pays Eve.

Eve has a second move of the same kind (`--mode reflect`). She forwards Alice's
frame to Bob and also sends a copy *back to Alice*. Alice's machine checks the tag
with the key it shares with Bob, finds it valid, and shows the command as if Bob
had sent it:

```
[alice -> bob] EVE REFLECTED that frame back to alice as well
```

```
bob> pay bob 100 usd
```

Bob never sent that message.

### 3.2 What went wrong

Look again at the box. Every ciphertext Bob's service accepted *was* produced by
Alice's machine. Unforgeability says that no adversary can produce a *new* valid
ciphertext: in the experiment of §2.8 the adversary wins only with a ciphertext
that decrypts to a message she never had encrypted. A replayed frame is not new.
It is a genuine ciphertext, sent once by Alice's machine and once more by Eve, and
it decrypts to exactly what Alice sent. The definition does not count it as a
forgery, so the theorem says nothing about it.

The same holds for the MAC underneath. Verification is a fixed function of the
key, the message and the tag: a pair that verified once verifies forever. KL §4.2
makes the point directly, with a bank transfer as its example. A MAC cannot detect
a replay by itself, and protection against replay has to come from a layer above
it.

The reflection fails the same way from the other side. Alice and Bob use one key
for both directions, so a tag that Alice's machine computed is exactly as valid
when it arrives at Alice's machine as when it arrives at Bob's.

The underlying problem is one of scope. Authenticated encryption is a property of
*individual* ciphertexts. A conversation between Alice and Bob is a *sequence* of
ciphertexts, and nothing so far says anything about sequences.

### 3.3 What can go wrong with a sequence

KL §5.4 lists what an active adversary can do to a session in which every message
is protected by authenticated encryption under one shared key:

| Attack | What Eve does | Why authenticated encryption allows it | Success probability |
|---|---|---|---|
| replay | delivers a recorded ciphertext again | it is genuine: it verifies and decrypts | $1$ |
| reordering | delivers $c_2$ before $c_1$ | each is valid on its own | $1$ |
| dropping | discards a ciphertext | nothing can prevent this; the goal is to detect it | $1$ |
| reflection | sends a ciphertext back to its sender | one key serves both directions | $1$ |

None of these produces a new ciphertext, so none contradicts Theorem 5.7. Every
one succeeds with probability $1$: Eve forwards, copies or withholds bytes, and
no key or guess is involved.

KL treats this setting deliberately informally. It notes that a formal definition
of a secure session is involved, and that the topic lies as much in network
security as in cryptography. This book follows KL. What Alice and Bob require is
stated precisely below, but as a list of receiver checks, not as an experiment
with a theorem.

### 3.4 The fix: counters and a direction byte

**Counters.** Each machine keeps two counters, one for each direction, both
starting at $0$ (KL §5.4). The sender includes its current counter with each
message and then increments it. The receiver accepts a message only if its
counter is exactly the next one expected, and only then increments its own. A
replayed message carries an old counter, and a reordered one carries the wrong
counter. A dropped message leaves a gap, so every message after it carries a
counter ahead of the one expected: dropping cannot be prevented, but it is
detected.

**Direction.** Each message carries a direction byte: `00` from the initiator
(Alice's machine) to the responder (Bob's), `01` the other way. A receiver accepts
only the direction it expects, so a reflected message is rejected. KL notes that
the common alternative in practice is a separate key for each direction.

**Where they go.** KL places the direction and the counter inside the encrypted
message. The project sends them in the clear and authenticates them instead, as
**associated data**: data that needs integrity but not secrecy is included in the
MAC input, $t \leftarrow \mathsf{Mac}_{k_M}(d \Vert c)$ (KL §5.3.1). The guarantee
is the same. Eve can read the counter, but she cannot change it without forging a
tag, and the counter is public anyway: it only counts messages.

**Stage 1c** (`PROTOCOL.md`, "Stage 1c"). A frame body is now the direction, an
8-byte counter, the IV, the ciphertext and the tag, with

$$
t = \mathsf{HMAC}_{k_M}(\mathit{dir} \,\Vert\, \mathit{seq} \,\Vert\, IV \,\Vert\, c).
$$

Alice's first two commands of a session leave her machine as

```
dir   seq                        IV                                                 ciphertext
00    00 00 00 00 00 00 00 00    07 56 5d 84 90 06 aa 55 ba e5 a5 b9 04 e7 53 f2    65 23 2f 44 b6 10 4b 7b 9f 10 39 03 dc c8 39 2f    pay bob 100 usd
00    00 00 00 00 00 00 00 01    91 ae c5 9e e2 e5 90 9f ab fc 91 a4 ac 8d fc 00    b5 56 58 79 81 00 6c b4 4a de e3 3d 46 06 67 bd    pay bob 50 usd
                              ^^
```

each followed by its 32-byte tag.

**The receiver's checks, in order.**

1. Verify the tag over everything except the tag itself. Reject on mismatch.
2. Check that the direction byte is the incoming direction. Reject otherwise.
3. Check that the counter equals the receive counter. Reject otherwise.
4. Decrypt, hand the command to the service, and increment the receive counter.

A rejected frame changes no counter, so a replay does not break the session:
the next genuine frame is still accepted. The tag is checked first, so the
direction and counter that steps 2 and 3 read are known to be the ones Alice's
machine sent.

**Eve's moves against stage 1c.** The replay:

```
[alice -> bob] 73 bytes: dir[1]=00  seq[8]=0000000000000000  iv[16]=83dd7cbf32ec183e..  ct[16]=dc20cc5c5c8d5112..  tag[32]=2d1d30f94ff8da55..
[alice -> bob] EVE REPLAYED that frame: sent it to bob twice
```

```
alice> pay bob 100 usd
bob: executing: pay bob 100 usd
bob: ledger: bob 100 usd
[warning: rejected a frame from alice: unexpected sequence number 0, expected 1]
```

The reflection, at Alice's end:

```
[warning: rejected a frame from bob: wrong direction 0x00 (a reflected frame)]
```

Dropping (`--mode drop --drop 2`). Alice sends three commands; Eve discards the
second:

```
[alice -> bob] EVE DROPPED alice's frame number 2
```

```
alice> pay bob 100 usd
bob: executing: pay bob 100 usd
bob: ledger: bob 100 usd
[warning: rejected a frame from alice: unexpected sequence number 2, expected 1]
```

The third command is rejected because the second never arrived, and the gap is
visible on Bob's screen. And the bit flip of chapter 2 still fails at step 1:

```
[warning: rejected a frame from alice: bad tag]
```

### 3.5 The new state of the game

Every command now travels in a session. It is encrypted and authenticated as in
stage 1b, and the tag also covers a direction byte and a per-direction counter,
which Bob's machine checks, in order, before decrypting anything. Eve cannot read
a command, change one, replay one, reorder two, or reflect one back to its sender:
each is rejected. If she drops a command, the next one exposes the gap. The only
thing left to her in the middle of the connection is to stop it altogether, which
no protocol can prevent and which Alice and Bob would see immediately.

---

## 4. Eve waits

> [!NOTE]
> **Where things stand.** Alice and Bob run stage 1c. Every command travels in a session: encrypted and authenticated under the pre-shared keys $k_E$ and $k_M$, with a direction byte and a per-direction counter under the tag, all checked before anything is decrypted. Eve cannot read, change, replay, reorder or reflect a command, and a dropped command exposes itself through the next one.
>
> Months after the conversation ended, Eve reads every command Alice ever sent.

### 4.1 Eve's move

Eve accepts that she cannot do anything to the session while it runs, and does
not try. Instead she keeps a copy of everything that passes through her program
(`messenger eve --stage 1c --mode passive --record`):

```
eve: recording every frame to recordings/1c.jsonl
[alice -> bob] 73 bytes: dir[1]=00  seq[8]=0000000000000000  iv[16]=140dc4087599c203..  ct[16]=93e38e6b100a1336..  tag[32]=259e3868309e4ba4..
[alice -> bob] 73 bytes: dir[1]=00  seq[8]=0000000000000001  iv[16]=ac3b553fbe19a825..  ct[16]=116aac1821dbb5b8..  tag[32]=07fcf519dbeadb77..
```

She forwards every frame untouched. Bob's service executes both commands and
nobody notices anything, because nothing has happened to the session. The
recording is one line per frame, the bytes as they crossed the wire:

```
{"stage": "1c"}
{"dir": "a2b", "body": "000000000000000000140dc4087599c20322852d369de5fbcc93e38e6b100a1336da236ebd20ceb807259e3868309e4ba4c2d5391b70df3729b7636f0604c0f4da0e8782a304536de5"}
```

Then she waits. Every session Alice and Bob ever hold is protected by the same
two keys, stored in the same 64-byte file, `keys/psk.bin`, on Alice's laptop and
on Bob's server. Laptops are stolen, backups are copied, servers are breached,
and the file does not change. When Eve eventually obtains it, she opens her
recordings with it (`messenger eve-decrypt`):

```
eve: read 2 frames recorded at stage 1c from recordings/1c.jsonl
[alice -> bob] EVE DECRYPTED seq 0: 'pay bob 100 usd'
[alice -> bob] EVE DECRYPTED seq 1: 'pay bob 50 usd'
eve: decrypted 2 of 2 recorded frames with the stolen key
```

Every tag verifies, because the key is genuine. Every command Alice sent, in
every session Eve recorded, decrypts at once.

This is the one move in the book where Eve obtains a secret by leaving the
network: the theft of the file is not a cryptographic attack, and the book does
not claim it is one. What the move shows is the cost of a theft that, sooner or
later, is to be expected.

### 4.2 What went wrong

Every definition so far begins the same way: a key is generated, and the
adversary never sees it. CPA security, CCA security, unforgeability: in each
experiment the key stays hidden for the whole game, and the guarantee is about an
adversary who never holds it. None of them says anything about an adversary who
records the ciphertexts now and obtains the key later. The guarantee of the box
was true for as long as the file stayed secret, and it said nothing about
afterwards.

The design made that gap as costly as possible. One key, generated once,
protected every session Alice and Bob would ever hold. Its theft therefore
exposed the entire past at once.

It also hid a second problem. The file had to reach both machines before the
first command was sent, over some channel Eve could not see. KL §11.1 calls this
the problem of **key distribution**: a key cannot simply be sent over the
insecure channel, because the eavesdropper would read it. Some other channel is
needed, such as meeting in person or a trusted courier. In an organization where
every pair of $N$ people needs its own key, that is

$$
\binom{N}{2} = \frac{N(N - 1)}{2}
$$

keys, each distributed in person, and every newcomer needs a key with everyone
already there. Alice and Bob met once to share `psk.bin`, and the arrangement
does not extend to anyone else.

### 4.3 What protection after a theft must mean

A protocol has **forward secrecy** if compromising a party's long-term secrets
does not expose the keys of sessions that took place before the compromise.
KL §13.7 introduces the property informally, in its account of TLS 1.3, and gives
no formal definition; this book uses it the same way. Stage 1c has no forward
secrecy: its only secret is long-term, and it is the session key.

Forward secrecy needs each session to have its own key, one that no stored secret
can reproduce, which means a key created when the session starts and erased when
it ends. Alice and Bob cannot meet before every session. The key must therefore
be created over the network itself, with Eve watching every byte. That is the
problem of **key exchange**, and in 1976 Diffie and Hellman showed it can be
solved (KL §11.3).

### 4.4 Cyclic groups and the Diffie–Hellman problems

A finite group $\mathbb{G}$ of order $q$ is **cyclic** if some element $g$, a
**generator**, satisfies $\mathbb{G} = \{g^0, g^1, \dots, g^{q-1}\}$ (J16). If $q$
is prime, every element other than the identity is a generator (J17). The map
$x \mapsto g^x$ is then a bijection from $\mathbb{Z}_q$ to $\mathbb{G}$ (J22), so a
uniform exponent gives a uniform group element (Bij, D8).

A **group-generation algorithm** $\mathcal{G}$ outputs
$(\mathbb{G}, q, g) \leftarrow \mathcal{G}(1^n)$, a cyclic group with an $n$-bit
order $q$ and a generator (J21). Hardness assumptions are always stated relative
to $\mathcal{G}$. Three problems, with $x, y, z$ uniform and independent in
$\mathbb{Z}_q$ (KL §9.3.2):

| Problem | Given | Task |
|---|---|---|
| discrete logarithm (DLog) | $g, g^x$ | find $x$ |
| computational Diffie–Hellman (CDH) | $g, g^x, g^y$ | compute $g^{xy}$ |
| decisional Diffie–Hellman (DDH) | $g, g^x, g^y$ and $h$ | decide whether $h = g^{xy}$ or $h = g^z$ |

**Definition (DDH; KL Def. 9.64).** The DDH problem is **hard relative to
$\mathcal{G}$** iff for every PPT algorithm $D$ there exists a negligible
$\mathsf{negl}$ such that for all $n$:

$$
\Bigl|\Pr\bigl[D(\mathbb{G}, q, g, g^x, g^y, g^z) = 1\bigr] - \Pr\bigl[D(\mathbb{G}, q, g, g^x, g^y, g^{xy}) = 1\bigr]\Bigr| \le \mathsf{negl}(n).
$$

In words: given $g^x$ and $g^y$, the element $g^{xy}$ looks like a uniform group
element to any efficient algorithm. As problems, DDH $\le$ CDH $\le$ DLog
(Reduce, G9): a DLog solver computes $g^{xy}$, and a CDH solver decides DDH. So
DDH hard implies CDH hard implies DLog hard, and DDH is the strongest of the three
assumptions (Stronger, G10). DDH is false in all of $\mathbb{Z}_p^*$, where the
parity of an exponent leaks; it is assumed in prime-order subgroups and in
suitable elliptic-curve groups (KL §9.3.3, §9.3.4).

### 4.5 Security against an eavesdropper

A key-exchange protocol is run by two parties with no shared secret, and ends with
both holding the same key. What it must achieve is that the key looks uniform to
someone who saw every message.

**The experiment $\mathsf{KE}^{\mathsf{eav}}_{\mathcal{A},\Pi}(n)$ (KL §11.3):**

1. Two parties holding $1^n$ run the protocol $\Pi$. This produces a transcript $\tau$ of every message sent, and a key $k$ output by both parties.
2. A uniform bit $b$ is chosen. If $b = 0$, set $\hat k := k$. If $b = 1$, choose $\hat k$ uniformly from the key space.
3. $\mathcal{A}$ is given $(\tau, \hat k)$ and outputs a bit $b'$.
4. The experiment outputs $1$ iff $b' = b$.

**Definition (KL Def. 11.1).** $\Pi$ is **secure in the presence of an
eavesdropper** iff for every PPT adversary $\mathcal{A}$ there exists a negligible
$\mathsf{negl}$ such that for all $n$:

$$
\Pr\bigl[\mathsf{KE}^{\mathsf{eav}}_{\mathcal{A},\Pi}(n) = 1\bigr] \le \tfrac12 + \mathsf{negl}(n).
$$

The adversary is handed the whole transcript and a candidate key, and must say
whether the key is the real one. Requiring the key to look *uniform*, not merely
hard to compute, is what makes it usable as a key for the schemes of chapters 1
to 3, whose proofs assume a uniform key. The adversary in this experiment sees
$\tau$ and sends nothing.

### 4.6 The Diffie–Hellman protocol

**Construction 11.2 (KL).**

1. Alice's machine runs $(\mathbb{G}, q, g) \leftarrow \mathcal{G}(1^n)$, chooses a uniform $x \in \mathbb{Z}_q$, computes $h_A := g^x$, and sends $(\mathbb{G}, q, g, h_A)$.
2. Bob's machine chooses a uniform $y \in \mathbb{Z}_q$, computes $h_B := g^y$, sends $h_B$, and outputs $k_B := h_A^{\,y}$.
3. Alice's machine outputs $k_A := h_B^{\,x}$.

Both machines hold the same value:

$$
\begin{aligned}
k_A &= (g^y)^x && \text{(definition of } k_A \text{ and } h_B\text{)} \\
&= g^{xy} && \text{(exponent rule, J6)} \\
&= (g^x)^y && \text{(exponent rule, J6)} \\
&= k_B. && \text{(definition of } k_B \text{ and } h_A\text{)}
\end{aligned}
$$

Eve sees $g^x$ and $g^y$. Computing $g^{xy}$ from them is exactly CDH; telling it
apart from a uniform element is exactly DDH.

**Theorem 11.3 (KL).** If the DDH problem is hard relative to $\mathcal{G}$, then
the Diffie–Hellman key-exchange protocol is secure in the presence of an
eavesdropper, with the key space taken to be $\mathbb{G}$.

This proof is given line by line. It is the template for every proof in the
course that reduces to a distinguishing assumption: the reduction embeds its
challenge where the scheme's secret would be, and the two worlds of the
assumption become the two values of the challenge bit.

**Proof.** Let $\mathcal{A}$ be a PPT eavesdropper. Construct a distinguisher $D$
for DDH: on input $(\mathbb{G}, q, g, h_1, h_2, h_3)$, run $\mathcal{A}$ on the
transcript $\tau := (\mathbb{G}, q, g, h_1, h_2)$ and the candidate key
$\hat k := h_3$, and output whatever bit $\mathcal{A}$ outputs. $D$ runs in
polynomial time because $\mathcal{A}$ does.

*Simulation.* If $h_3 = g^{xy}$, then $\mathcal{A}$ sees a real transcript with
the real key, which is exactly its view in the experiment when $b = 0$. If
$h_3 = g^z$ for a uniform $z$ independent of $x$ and $y$, then $h_3$ is a uniform
element of $\mathbb{G}$ (Bij, D8), independent of $\tau$, which is exactly its
view when $b = 1$. So by Sim (G6):

$$
\begin{aligned}
\Pr[b' = 1 \mid b = 0] &= \Pr\bigl[D(\mathbb{G}, q, g, g^x, g^y, g^{xy}) = 1\bigr], && \text{(Sim, G6)} \\
\Pr[b' = 1 \mid b = 1] &= \Pr\bigl[D(\mathbb{G}, q, g, g^x, g^y, g^z) = 1\bigr]. && \text{(Sim, G6)}
\end{aligned}
$$

*Bookkeeping.* Apply the win-probability identity, then substitute:

$$
\begin{aligned}
\Pr\bigl[\mathsf{KE}^{\mathsf{eav}}_{\mathcal{A},\Pi}(n) = 1\bigr]
&= \tfrac12 + \tfrac12\Bigl(\Pr[b' = 1 \mid b = 1] - \Pr[b' = 1 \mid b = 0]\Bigr) && \text{(G1)} \\
&= \tfrac12 + \tfrac12\Bigl(\Pr\bigl[D(\dots, g^z) = 1\bigr] - \Pr\bigl[D(\dots, g^{xy}) = 1\bigr]\Bigr) && \text{(the two Sim lines)} \\
&\le \tfrac12 + \tfrac12\,\Bigl|\Pr\bigl[D(\dots, g^z) = 1\bigr] - \Pr\bigl[D(\dots, g^{xy}) = 1\bigr]\Bigr| && \text{(} x \le |x| \text{, E5)} \\
&\le \tfrac12 + \tfrac12\,\mathsf{negl}(n). && \text{(DDH, KL Def. 9.64)}
\end{aligned}
$$

The last line is $\tfrac12$ plus a negligible function (NeglCl, F2), which is the
bound Definition 11.1 requires. $\blacksquare$

### 4.7 Elliptic curves and X25519

The project runs Diffie–Hellman in an elliptic-curve group (KL §9.3.4). An
elliptic curve over $\mathbb{F}_p$ is the set of solutions of
$y^2 = x^3 + ax + b \bmod p$ together with a point at infinity $\mathcal{O}$, and
with the chord-and-tangent addition law it is an abelian group (J32). It is
written additively:

| Multiplicative | Additive (curves) |
|---|---|
| generator $g$ | base point $G$ |
| $g^x$ | $xG$ |
| $(g^x)^y = g^{xy}$ | $y(xG) = (xy)G$ |
| find $x$ from $g^x$ | find $x$ from $xG$ |

Alice's machine sends $A := aG$, Bob's sends $B := bG$, and both compute
$aB = bA = (ab)G$ (J35). The reason for curves is size. The best known attacks on
well-chosen curves are generic and cost about $\sqrt{q}$ group operations, while
subgroups of $\mathbb{Z}_p^*$ also face the number field sieve. At 128-bit
security a curve needs a 256-bit group order, where $\mathbb{Z}_p^*$ needs a
3072-bit $p$ (KL §10.4, M7).

**X25519** is Diffie–Hellman on Curve25519, over $p = 2^{255} - 19$ (J34). The
curve's order is not prime; the function works in its large prime-order subgroup.
Shares and the shared value are 32 bytes each.

### 4.8 From a group element to keys

Theorem 11.3 says that the shared value looks like a uniform **group element**.
AES and HMAC need uniform **bit strings**. KL §11.3 says to apply a
key-derivation function to the shared value.

**Definition (min-entropy; KL Def. 6.12).** A distribution has $m$ bits of
**min-entropy** if every value occurs with probability at most $2^{-m}$.

A **key-derivation function** turns a value with high min-entropy into a string
that is close to uniform (KL §6.6.4). If a hash function $H$ is modelled as a
random oracle (L4), $H$ is a good key-derivation function: an adversary making $q$
queries hits the secret input with probability at most $q \cdot 2^{-m}$ (union
bound, A5), and unless she does, the output is uniform from her point of view.

The project uses HKDF, a standardized key-derivation function built from HMAC, to
produce 64 bytes, and splits them into $k_E$ and $k_M$. That also delivers the
independent keys Theorem 5.7 requires. Both shares go in as the salt, binding the
keys to this one handshake:

$$
k_E \,\Vert\, k_M = \mathsf{HKDF}(Z,\ \mathit{salt} = A \,\Vert\, B,\ \mathit{info} = \texttt{cs407-messenger/v2/keys}).
$$

### 4.9 The fix: stage 2

There is no key file. Each session opens with two handshake frames
(`PROTOCOL.md`, "Stage 2"), each a type byte followed by a fresh X25519 share:

```
HELLO        01   54 22 60 46 45 07 10 4f b6 60 74 2d d6 8d ac 43 f8 f7 36 6d 97 14 67 99 b2 87 7e ec 92 84 8a 38    A = aG
HELLO_REPLY  02   d2 15 bb e7 b7 0b d6 1c 60 a2 52 0e 00 95 36 1d 7c 13 27 f8 ac db d0 fa 03 e1 31 47 1b f1 c5 6f    B = bG
```

Both machines compute $Z$ and derive the same session keys:

```
k_E   ed 2b 00 73 33 56 d6 98 84 34 49 42 5c 11 4e c9 32 96 8b da 37 f0 78 7c cb 74 df 01 c9 38 87 75
k_M   a7 67 47 85 64 f0 58 11 7e 38 a3 4d 0e 39 07 5f cd 09 3d 58 9d c9 55 7d d6 2d 6d 87 dd a6 c5 09
```

Every command then travels exactly as in stage 1c, under these keys, with a type
byte `10` (DATA) in front and covered by the tag. The secrets $a$ and $b$ exist
only in the two machines' memory, for the length of the handshake, and are never
written anywhere.

**Eve's move against stage 2.** She records the session as before:

```
[alice -> bob] 33 bytes: type[1]=01  share[32]=4bed07f08d124502..
[bob -> alice] 33 bytes: type[1]=02  share[32]=7a315e1a26bbf9d4..
[alice -> bob] 74 bytes: type[1]=10  dir[1]=00  seq[8]=0000000000000000  iv[16]=2ad3c5b2362e6b86..  ct[16]=99f8a798f9e7b7ec..  tag[32]=2cb8ff2a8e6e5922..
```

When she later breaks into Alice's laptop, there is no key file to take. Her tool
says so, and why:

```
eve: recorded 1 encrypted DATA frame; no stored key opens it:
eve:   each is sealed with k_E || k_M = HKDF(Z, salt = A || B),
eve:   where Z = X25519(a, B) = X25519(b, A).
eve:   A and B are the shares above, public; Z needs a or b as well.
eve:   a and b were ephemeral: made fresh for this one handshake, held
eve:   only in Alice's and Bob's memory, dropped when it ended, and
eve:   never written to any file. There is no file to steal.
```

Computing $Z$ from $A$ and $B$ alone is CDH, and by Theorem 11.3 even recognizing
the right keys is infeasible under DDH. The recording stays closed.

### 4.10 The new state of the game

Alice and Bob no longer share any long-term secret. Each session begins with an
X25519 key exchange whose secrets are fresh and are erased when the handshake
ends; the session keys are derived from the shared value with HKDF, and every
command then travels in the session of stage 1c under those keys. By KL
Theorem 11.3, under the DDH assumption, an eavesdropper who sees the whole
handshake cannot tell the session key from a uniform one. Alice and Bob never had
to meet, and since nothing that could reproduce a session key is ever stored, no
later theft exposes a past session.

---

## 5. Eve stands in the middle

> [!NOTE]
> **Where things stand.** Alice and Bob run stage 2. They share no long-term secret. Each session begins with an X25519 key exchange whose secrets are fresh and erased when the handshake ends, the session keys come from HKDF, and every command travels in the session of stage 1c under them. By KL Theorem 11.3, under the DDH assumption, an eavesdropper who sees the whole handshake cannot tell the session key from a uniform one; and no later theft exposes a past session.
>
> Alice sends `pay bob 100 usd`. Bob's service executes `pay eve 900 usd`.

### 5.1 Eve's move

Eve no longer forwards the handshake. She takes part in it, once with each side
(`messenger eve --stage 2 --mode mitm --replace bob eve --replace 100 900`).

Alice's machine sends its HELLO with share $A = aG$. Eve keeps it, chooses her own
secret $e_1$, and answers Alice with $E_1 = e_1 G$ as if she were Bob. She chooses
a second secret $e_2$ and sends Bob a HELLO of her own with $E_2 = e_2 G$, as if
she were Alice. Bob answers her with $B = bG$. Each side completes a perfectly
correct handshake, with Eve:

```
[alice -> bob] 33 bytes: type[1]=01  share[32]=f1ceeae7aa7e5f25..
[bob -> alice] EVE ANSWERED alice's HELLO with my share E1=efb525fd6d44890a..
[alice -> bob] EVE SENT bob my own HELLO with E2=d7ab010622708a86..
[bob -> alice] EVE keys shared with alice: k_E=79a712820562f893.. k_M=bc18dde68318c29b..
[bob -> alice] 33 bytes: type[1]=02  share[32]=8067bb18aa773550..
[alice -> bob] EVE keys shared with bob:   k_E=33c18e92135d056d.. k_M=357790bed7d7a2fa..
```

Eve now holds two sets of session keys: one she shares with Alice, one she shares
with Bob. When Alice's command arrives, Eve checks its tag and decrypts it with the
first set, reads it, rewrites it, then encrypts and tags it under the second set,
with the direction byte and counter Bob expects:

```
[alice -> bob] 74 bytes: type[1]=10  dir[1]=00  seq[8]=0000000000000000  iv[16]=89ee86cab68f973b..  ct[16]=40dc42953672e56f..  tag[32]=dfc3f9169fc23942..
[alice -> bob] EVE READ plaintext 'pay bob 100 usd'
[alice -> bob] EVE REWROTE 'pay bob 100 usd' -> 'pay eve 900 usd'
```

Bob's machine receives a frame with a valid tag, the right direction and the right
counter, under the session keys it just derived, and his service executes it:

```
alice> pay eve 900 usd
bob: executing: pay eve 900 usd
bob: ledger: eve 900 usd
```

Neither side sees any warning. Every check of stages 1b and 1c passed, because
every frame each side received was correctly sealed under that side's session
keys.

### 5.2 What went wrong

Theorem 11.3 is true. Its adversary is handed the transcript and sends nothing:
in the experiment of §4.5 the two parties run the protocol *with each other*, and
the adversary only watches. Eve did not watch. She sent messages of her own, and
neither party ran the protocol with the other. Each ran it with Eve, and the key
each obtained is a perfectly good key, shared with her.

The session layer could not help either. Authenticated encryption guarantees that
an accepted frame came from someone holding the key, and Eve holds the key. The
weakness is not in any frame but in the handshake: nothing in it tells Alice's
machine that the share it received came from Bob.

### 5.3 The attack, formally

**Setting.** Eve is active on the path. The parties run Construction 11.2.

**Attack.**

1. Alice's machine sends $h_A = g^x$. Eve keeps it, chooses $e_2$, and sends $g^{e_2}$ to Bob.
2. Bob's machine sends $h_B = g^y$. Eve keeps it, chooses $e_1$, and sends $g^{e_1}$ to Alice.
3. Alice's machine outputs $k_A = (g^{e_1})^x$. Bob's machine outputs $k_B = (g^{e_2})^y$.

Eve computes both keys from what she holds:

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

**Success probability.** $1$. Every message either party receives is distributed
exactly as in an honest run: a uniform group element during the handshake, and
correctly sealed frames afterwards. Neither party can detect anything (KL §11.3,
and KL Exercise 11.3, which asks for exactly this attack).

KL is explicit about the way out. Security against an active adversary in the
middle cannot be achieved unless the parties share some information in advance
(KL §11.3). That information cannot be a secret key: avoiding one was the point
of chapter 4. It can be something public, as long as each party has an
*authentic* copy of it.

### 5.4 Digital signatures

A **signature scheme** lets one party, holding a private key, produce a tag on a
message that anyone holding the matching public key can check.

**Definition (KL Def. 13.1).** A signature scheme is three PPT algorithms
$\Pi = (\mathsf{Gen}, \mathsf{Sign}, \mathsf{Vrfy})$:

- $(pk, sk) \leftarrow \mathsf{Gen}(1^n)$;
- $\sigma \leftarrow \mathsf{Sign}_{sk}(m)$;
- $b := \mathsf{Vrfy}_{pk}(m, \sigma)$, with $b = 1$ meaning valid;

with $\mathsf{Vrfy}_{pk}(m, \mathsf{Sign}_{sk}(m)) = 1$ except with negligible
probability over $\mathsf{Gen}$.

**The experiment $\mathsf{Sig\text{-}forge}_{\mathcal{A},\Pi}(n)$ (KL §13.2):**

1. $(pk, sk) \leftarrow \mathsf{Gen}(1^n)$.
2. $\mathcal{A}$ is given $pk$ and oracle access to $\mathsf{Sign}_{sk}(\cdot)$. Let $\mathcal{Q}$ be the set of messages it queries.
3. $\mathcal{A}$ outputs $(m, \sigma)$.
4. The experiment outputs $1$ iff $\mathsf{Vrfy}_{pk}(m, \sigma) = 1$ and $m \notin \mathcal{Q}$.

**Definition (KL Def. 13.2).** $\Pi$ is **existentially unforgeable under an
adaptive chosen-message attack** iff for every PPT adversary $\mathcal{A}$ there
exists a negligible $\mathsf{negl}$ such that for all $n$:

$$
\Pr\bigl[\mathsf{Sig\text{-}forge}_{\mathcal{A},\Pi}(n) = 1\bigr] \le \mathsf{negl}(n).
$$

This is the MAC definition of §2.5 with the key split in two: the adversary holds
$pk$ and can check anything herself, so she needs no verification oracle.

| | MAC | Signature |
|---|---|---|
| keys | one shared secret per pair of parties | one key pair per signer |
| who can verify | holders of the shared secret | anyone holding $pk$ |
| needs a shared secret first | yes | no; only an authentic copy of $pk$ |

The last row is why Alice and Bob use signatures here. A MAC would need the very
shared secret the handshake exists to create.

### 5.5 RSA, and why plain RSA signatures fail

$\mathsf{GenRSA}(1^n)$ outputs $(N, e, d)$ with $N = pq$ for $n$-bit primes $p, q$,
$\gcd(e, \phi(N)) = 1$ and $ed = 1 \bmod \phi(N)$ (K5). Then
$f_e(x) := [x^e \bmod N]$ is a permutation of $\mathbb{Z}_N^*$ whose inverse is
$f_d$ (K4). The **RSA assumption** (KL Def. 9.46, K6) is that, given $(N, e, y)$
for a uniform $y \in \mathbb{Z}_N^*$, no PPT algorithm finds $x$ with
$x^e = y \bmod N$ except with negligible probability. It is a statement about a
*uniform* $y$, and says nothing when the adversary can influence $y$.

**Plain RSA signatures (KL §13.4.1).** $pk = (N, e)$ and $sk = (N, d)$;
$\mathsf{Sign}_{sk}(m) := [m^d \bmod N]$; $\mathsf{Vrfy}_{pk}(m, \sigma) = 1$ iff
$\sigma^e = m \bmod N$. Two forgeries break it.

**No-message forgery.** Given only $pk$, choose any $\sigma \in \mathbb{Z}_N^*$,
set $m := [\sigma^e \bmod N]$, and output $(m, \sigma)$. It verifies by
construction, and $\mathcal{Q} = \emptyset$. Success probability $1$. The forger
does not choose $m$, and the definition does not require her to.

**Forging a chosen message with two queries.** To forge on a chosen
$m \in \mathbb{Z}_N^*$: choose a uniform $m_1 \in \mathbb{Z}_N^*$, set
$m_2 := [m \cdot m_1^{-1} \bmod N]$, obtain signatures $\sigma_1, \sigma_2$ on
$m_1, m_2$, and output $(m, \sigma)$ with $\sigma := [\sigma_1 \sigma_2 \bmod N]$.
It verifies:

$$
\begin{aligned}
\sigma^e &= (\sigma_1 \sigma_2)^e && \text{(definition of } \sigma\text{)} \\
&= \sigma_1^{\,e}\, \sigma_2^{\,e} && \text{(exponent rule in an abelian group, J6)} \\
&= m_1 m_2 && \text{(} \sigma_i = m_i^{\,d} \text{, and K4)} \\
&= m \bmod N. && \text{(definition of } m_2\text{)}
\end{aligned}
$$

Success probability $1$, as long as $m \notin \{m_1, m_2\}$, which fails only with
negligible probability over the choice of $m_1$.

### 5.6 RSA-FDH and RSA-PSS

**Construction 13.6 (KL), RSA-FDH.** Let $H : \{0,1\}^* \to \mathbb{Z}_N^*$ be a
hash function. $\mathsf{Sign}_{sk}(m) := [H(m)^d \bmod N]$, and
$\mathsf{Vrfy}_{pk}(m, \sigma) = 1$ iff $\sigma^e = H(m) \bmod N$.

Hashing blocks both forgeries: the first would need a preimage of $\sigma^e$
under $H$, and the second would need messages with
$H(m) = H(m_1) \cdot H(m_2) \bmod N$.

**Theorem 13.7 (KL).** If the RSA problem is hard relative to $\mathsf{GenRSA}$ and
$H$ is modelled as a random oracle, then RSA-FDH is existentially unforgeable.

The proof is a reduction skeleton. Given an RSA challenge $(N, e, y)$, the
reduction $\mathcal{A}'$ runs the forger $\mathcal{A}$ with $pk = (N, e)$ and
answers its random-oracle queries itself (L4).

- It guesses the index $j$ of the hash query whose message $\mathcal{A}$ will forge on, and answers that query with $y$.
- It answers every other query $m_i$ by choosing a uniform $\sigma_i$ and returning $[\sigma_i^{\,e} \bmod N]$. That answer is uniform, because $f_e$ is a permutation (K4; Bij, D8), and $\mathcal{A}'$ now knows the signature $\sigma_i$ on $m_i$, so it can answer signing queries without $d$.
- If $\mathcal{A}$ forges on the $j$-th message, its $\sigma$ satisfies $\sigma^e = y$, which solves the RSA instance.

With $q$ the number of hash queries (Guess, G12):

$$
\Pr\bigl[\mathsf{RSA\text{-}inv}_{\mathcal{A}',\mathsf{GenRSA}}(n) = 1\bigr] = \frac{\Pr\bigl[\mathsf{Sig\text{-}forge}_{\mathcal{A},\Pi}(n) = 1\bigr]}{q(n)}.
$$

Since $q$ is a polynomial, a non-negligible forging probability would give a
non-negligible inversion probability (F3).

The **random-oracle model** treats $H$ as a uniformly random function that every
party, the adversary included, can only query (KL §6.5, L4). It is a model, not an
assumption: no real hash function is a random oracle. A proof in it shows that
the scheme has no weakness other than one in the hash function.

**RSA-PSS.** KL §13.4.2 notes that a randomized variant of RSA-FDH has been part of
the PKCS #1 standard since version 2.1. That variant is RSA-PSS, and it is what
the project uses, with SHA-256 and a 3072-bit modulus for 128-bit security (M7).
Its shape is that of RSA-FDH: hash and encode the message into
$\mathbb{Z}_N^*$, then apply $f_d$. Schnorr-family signatures (ECDSA, Ed25519) are
deliberately not used.

### 5.7 Signing the handshake

Each party now has a long-term signing key, and each has an authentic copy of the
other's public key. During the Diffie–Hellman exchange, each machine signs the
**transcript**: a role label, both shares, and the fingerprints of both parties'
public keys (`PROTOCOL.md`, "Stage 3"):

$$
\begin{aligned}
\sigma_B &= \mathsf{Sign}_{sk_B}(\texttt{cs407-messenger/v3/responder} \,\Vert\, A \,\Vert\, B \,\Vert\, \mathit{fp}_A \,\Vert\, \mathit{fp}_B), \\
\sigma_A &= \mathsf{Sign}_{sk_A}(\texttt{cs407-messenger/v3/initiator} \,\Vert\, A \,\Vert\, B \,\Vert\, \mathit{fp}_A \,\Vert\, \mathit{fp}_B).
\end{aligned}
$$

**Why the attack of §5.1 now fails.** Suppose Eve replaces Bob's share, so that
Alice's machine sees $\tilde B \ne B$. It accepts only with a valid signature,
under $pk_B$, on the transcript containing $\tilde B$. Bob's machine signs only
transcripts containing shares it generated itself, freshly for each run. So Bob
has never signed that transcript, except with the negligible probability that one
of his own shares equals $\tilde B$. Making Alice's machine accept therefore means
producing a valid signature on a message outside $\mathcal{Q}$, which is a forgery
in $\mathsf{Sig\text{-}forge}$ and happens with negligible probability
(KL Def. 13.2). The same argument protects Bob through Alice's signature. If Eve
replaces neither share, she was passive during the handshake, and Theorem 11.3
applies to the key.

**Why the whole transcript.** If Bob's machine signed only its own share, Eve
could record a signed share from one run and replay it in another, and the
signature would not bind the key to this run or to this peer. Signing both shares
and both identities ties each signature to one handshake between two named
parties. The role labels stop either party's signature from being accepted as the
other's.

**The status of this argument.** KL gives no formal definition of key exchange
against an active adversary, and remarks that one would be complicated (KL §11.3).
The argument above is a reduction sketch, not a theorem from the book. The same
pattern, Diffie–Hellman with a signature over the handshake, is the core of the
TLS 1.3 handshake that KL describes in §13.7.

### 5.8 Authentic public keys by fingerprint

Signatures move the problem rather than remove it: Alice's machine needs Bob's
*authentic* public key. If Eve can substitute her own, she signs her own shares,
and the attack of §5.1 returns. The scalable solution is certificates
(KL §13.6), which the project leaves out. Instead, each user compares a short
**fingerprint** of the other's key over a channel Eve does not control, such as
reading it aloud in person. That is the information shared in advance that §5.3
said any defence must have.

**Fingerprinting (KL §6.6.1).** The fingerprint is $H(pk)$ for a collision-resistant
hash $H$, here SHA-256 of the encoded public key. Alice's machine accepts a
received key $pk'$ only if $H(pk')$ equals the fingerprint she was given
(`messenger keygen identity`, `messenger fingerprint`):

```
alice   389c f376 056c f70f 5f7a 9b48 9679 5d92 f6b1 ef9d a4e4 e0c5 4f8b f5af 47a5 04ad
bob     508a 72f3 e598 a450 7da0 2100 f6d8 2256 b910 6014 71e3 922a db0b 9af5 6683 598c
```

To pass the check with a key of her own, Eve would need $pk_E \ne pk_B$, with a
private key she knows, such that $H(pk_E) = H(pk_B)$. Since $pk_B$ is fixed and
honestly generated, that is a second preimage, and second-preimage resistance
follows from collision resistance (KL §6.1, H16). A generic collision search on an
$\ell$-bit hash needs about $2^{\ell/2}$ evaluations, by the birthday bound: among
$q$ uniform values in a set of size $N$,

$$
\Pr[\text{some two are equal}] \le \frac{q^2}{2N} \qquad \text{(D5)}.
$$

For $\ell = 256$ that is about $2^{128}$ work, matching the 128-bit level of every
other parameter.

### 5.9 The fix: stage 3

The handshake grows to three frames (`PROTOCOL.md`, "Stage 3"). A public key
travels as a 2-byte length and its 422-byte encoding; a signature is 384 bytes:

```
HELLO        01   A(32)   len(2) pk_A(422)                  457 bytes
HELLO_REPLY  02   B(32)   len(2) pk_B(422)   sig_B(384)     841 bytes
FINISH       03                              sig_A(384)     385 bytes
```

Alice's machine checks Bob's key against the pinned fingerprint, then his
signature, and only then sends FINISH. Bob's machine checks Alice's key and her
signature on FINISH, and accepts no command until both pass. The session keys are
derived as in stage 2, with `info = cs407-messenger/v3/keys`, and commands travel
exactly as before.

**Eve's moves against stage 3.** First she swaps the shares as in §5.1, forwarding
the real public keys and signatures (`--mode mitm`):

```
[alice -> bob] EVE SWAPPED alice's share for my E2=1a980e2a170e52d2.., kept alice's key
[bob -> alice] EVE SWAPPED bob's share for my E1=70760de646a4763e.., forwarded bob's real public key and signature
```

Bob's signature covers $B$, and Alice's machine saw $E_1$:

```
alice: [handshake failed: bad signature: the peer's signature does not match the handshake as we saw it; closing the connection]
bob:   [handshake failed: connection closed during the handshake; closing the connection]
```

Then she substitutes her own key as well, and signs with it
(`--mode mitm --identity keys/eve.pem`):

```
[alice -> bob] EVE SWAPPED alice's share for my E2=b69240fa62bc172b.., and alice's public key for MINE
[alice -> bob] EVE SENT bob a FINISH signed with MY key (4f59 5f4c 0c16 2315 22e7 ac0c 5f3f 90ac 1355 fb7e 39a1 aaa3 d6e3 5c85 685c 02e7)
[bob -> alice] EVE SENT alice E1=f2c4d3bb5b6588ec.. with MY public key and MY signature
```

Her signatures are valid, but her key is not the one either side pinned:

```
alice: [handshake failed: fingerprint mismatch: the peer's key is 4f59 5f4c 0c16 2315 22e7 ac0c 5f3f 90ac 1355 fb7e 39a1 aaa3 d6e3 5c85 685c 02e7, but the pinned one is 508a 72f3 e598 a450 7da0 2100 f6d8 2256 b910 6014 71e3 922a db0b 9af5 6683 598c; closing the connection]
bob:   [handshake failed: fingerprint mismatch: the peer's key is 4f59 5f4c 0c16 2315 22e7 ac0c 5f3f 90ac 1355 fb7e 39a1 aaa3 d6e3 5c85 685c 02e7, but the pinned one is 389c f376 056c f70f 5f7a 9b48 9679 5d92 f6b1 ef9d a4e4 e0c5 4f8b f5af 47a5 04ad; closing the connection]
```

In both runs no command is ever accepted.

**Chapter 4's property survives.** The long-term RSA keys only sign; they are not
an input to the shared value. Eve's recording of a stage 3 session stays closed
even with Alice's signing key in hand (`messenger eve-decrypt --identity keys/alice.pem`):

```
eve: --identity: loaded 389c f376 056c f70f.. (alice's key, as recorded in the handshake)
eve:   it is an RSA-PSS signing key: in the handshake it only signed
eve:   the transcript. It encrypted nothing and is not an input to Z,
eve:   so it yields no session key. It would let Eve impersonate its
eve:   owner in a future handshake, not read this past one.
```

### 5.10 The new state of the game

Each session now begins with an authenticated key exchange. Both machines run
X25519 with fresh secrets, each signs the full transcript with its long-term
RSA-PSS key, and each checks the other's public key against a fingerprint
compared in person and the other's signature, before any command is sent or
accepted. A man in the middle must either forge a signature, which RSA-PSS
prevents under the RSA assumption in the random-oracle model, or present a key
whose fingerprint matches, which collision resistance of SHA-256 prevents.
Everything earlier still holds: commands are encrypted, authenticated, ordered
and directional, and stealing any key later reveals no past session.

---

## 6. What Eve can still do

> [!NOTE]
> **Where things stand.** Alice and Bob run stage 3. Each session begins with an authenticated key exchange: X25519 with fresh secrets, each side's signature over the full transcript, and each side's public key checked against a fingerprint compared in person. Every command is then encrypted, authenticated, ordered and directional. A man in the middle must forge an RSA-PSS signature or a SHA-256 second preimage, and no later theft of any key reveals a past session.
>
> Alice sends `pay bob 50 usd`. Bob's service never receives it.

### 6.1 Eve's move

Eve forwards the handshake and Alice's first command untouched, and watches
(`messenger eve --stage 3 --mode passive`):

```
[alice -> bob] 457 bytes: type[1]=01  share[32]=8e1c93fcd9664456..  pk[422]=308201a2300d0609..
[bob -> alice] 841 bytes: type[1]=02  share[32]=063b474e8b82a2e4..  pk[422]=308201a2300d0609..  sig[384]=b928ad8a2cd60dd3..
[alice -> bob] 385 bytes: type[1]=03  sig[384]=a5b8bc7e37cb83dd..
[alice -> bob] 74 bytes: type[1]=10  dir[1]=00  seq[8]=0000000000000000  iv[16]=b64abe601abb8ae6..  ct[16]=98af5cbb55bfe7ad..  tag[32]=ccef644e25e40776..
```

Then she stops forwarding and closes both connections. Bob's service has
executed the first command; the second, `pay bob 50 usd`, never arrives. Each
side sees only that the other went away:

```
alice> pay bob 100 usd
bob: executing: pay bob 100 usd
bob: ledger: bob 100 usd
[alice closed the connection]
```

```
[bob closed the connection]
```

Neither side can tell an attack from a network failure, and Alice cannot tell
whether her second command reached Bob's service before the line went down.

Eve also learned things without decrypting anything. The HELLO carries Alice's
public key in the clear, and its SHA-256 is the fingerprint Alice publishes:

```
389c f376 056c f70f 5f7a 9b48 9679 5d92 f6b1 ef9d a4e4 e0c5 4f8b f5af 47a5 04ad
```

So Eve knows exactly who is talking to Bob, and when. The DATA frame is 74 bytes,
which means its command had at most 15 bytes and fitted in one block. A command
of 16 bytes or more, such as `pay bob 1000 usd`, pads to two blocks and travels
as a 90-byte frame. From the frame length alone, Eve can tell an order to Bob of
1000 dollars or more from one of less.

### 6.2 What the guarantees never covered

Each of these follows from the precise statements of earlier chapters. None is a
flaw in a proof; each lies outside what the definitions promise.

**Cutting the line.** No protocol can make Eve deliver bytes. KL §5.4 says as much
of dropping: nothing prevents it, and the goal can only be to detect it. Stage 1c
detects a dropped command when a later one arrives. A command that is the last
one before the line goes down leaves no later one to expose the gap, and the
sender cannot learn whether it was executed. Real systems handle this above the
cryptography, with acknowledgements and idempotent commands.

**Lengths, timing and identities.** The definitions of §1.10 let the scheme reveal
the message's length: the two candidate messages must have equal length, so
length is excluded from what is hidden. KL §3.2.1 gives examples where length
alone is damaging; the payment amount above is another. The usual mitigation is
to pad every message to a fixed length before encrypting. None of the definitions
says anything about *when* messages are sent or *between whom*; IP addresses are
visible at every hop, and stage 3 also sends both public keys in the clear.
Hiding them requires encrypting the handshake itself, which TLS 1.3 does for most
of its messages.

**A stolen signing key.** Chapter 4's guarantee is about the past. If Eve steals
`keys/alice.pem`, she cannot read any recorded session, but she can sign as Alice
in every future handshake, and Bob's machine will accept her. Nothing in stage 3
lets Alice withdraw a compromised key; certificates and their revocation, which
KL §13.6 covers, exist partly for this.

**The comparison done by people.** Stage 3 rests on the two fingerprints having
been compared over a channel Eve did not control. If Alice accepts a fingerprint
read to her by Eve, or skips the comparison, the substitution in §5.9 succeeds:
Eve's signatures are valid, and the only check that caught them is the one that
was skipped.

**Two details of the handshake.** Bob's machine signs before it knows who it is
talking to, since it checks Alice's fingerprint only when FINISH arrives; anyone
who connects obtains a signature from Bob. This is harmless because the signature
covers both shares and both identities, and so cannot be reused in another
session or with another peer. And Bob's machine never confirms to Alice's that it
derived the same keys: if Bob's machine aborts after Alice's has sent FINISH,
Alice's machine learns only that the connection closed. In the swapped-share run
of §5.9 this is exactly what happened at Bob's end.

**The status of the proofs.** Each stage rests on stated assumptions: AES is a
pseudorandom permutation; HMAC-SHA256 is a secure MAC and SHA-256 is collision
resistant; DDH is hard in the X25519 group; the RSA problem is hard; and the hash
functions inside RSA-PSS and HKDF behave as random oracles, which no real hash
function does. Stage 3's own argument (§5.7) is a sketch, because KL gives no
formal definition for key exchange against an active adversary.

**Composing it ourselves.** Every primitive in this book comes from a standard
library, but the composition, meaning the layering, the counters, the handshake
and the choice of what gets signed, was designed for this book and has had no
public review. Kerckhoffs' third argument (§1.8) applies to protocols as much as
to ciphers: a design is trusted after many people have tried to break it and
failed. KL §13.7 describes TLS, a standardized protocol built from the same ideas:
an authenticated Diffie–Hellman handshake, followed by a record layer that uses
authenticated encryption with sequence numbers. In practice, two machines in
Alice and Bob's position would use TLS or a similar reviewed protocol, and not a
composition of their own.

### 6.3 Where the book stops

Every chapter of this book followed the same pattern: a guarantee, true as stated;
an attack outside its statement; a definition that brought the attack inside; and
a construction that met the new definition. The last chapter has no construction.
Some of what Eve can still do, such as cutting the line, cannot be prevented by any
protocol. The rest, such as hiding lengths and identities or revoking keys, is
handled by systems and standards beyond this course. What the book leaves is the
method. A guarantee is exactly as broad as its definition, and what an adversary
can do outside that definition is where the next attack will come from.

---

## Summary: which result backs which stage

| Stage | Construction | Definition met | Result (KL) | What Eve did next | Chapter |
|---|---|---|---|---|---|
| 0 | plaintext over TCP | none | | read and rewrite every command | 1 |
| 1a | AES-256-CBC, pre-shared key | CPA security (Def. 3.21) | Thm. 3.32 | flipped bits through the IV | 2 |
| 1b | CBC, then HMAC-SHA256 over IV and ciphertext | authenticated encryption (Def. 5.3) | Thm. 5.7 | replayed and reflected commands | 3 |
| 1c | direction byte and counter under the tag | secure session (informal) | §5.4 | recorded traffic, then stole the key | 4 |
| 2 | X25519, HKDF, then the 1c session | key exchange secure against an eavesdropper (Def. 11.1); forward secrecy (informal) | Thm. 11.3; §13.7 | stood in the middle of the handshake | 5 |
| 3 | transcript signed with RSA-PSS, fingerprints pinned | unforgeable signatures (Def. 13.2); collision resistance (Def. 6.2) | Thm. 13.7 (for RSA-FDH); §6.6.1; sketch §5.7 | cut the line; observed lengths and identities | 6 |

Assumptions the final protocol rests on:

- AES is a pseudorandom permutation.
- HMAC-SHA256 is a secure MAC, and SHA-256 is collision resistant.
- DDH is hard in the X25519 group.
- The RSA problem is hard, and the hash inside RSA-PSS behaves as a random oracle.
- HKDF behaves as a random oracle on the Diffie–Hellman output.
- The fingerprints were compared over a channel Eve did not control.

---

## Appendix: rules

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
| H2, H3 | EAV security, multiple-message EAV security | §1.10 |
| H4 | CPA security | §1.10 |
| H6 | CCA security | §2.4 |
| H9, H10 | PRP, strong PRP | §1.11 |
| H11, H12 | MAC unforgeability, strong unforgeability | §2.5 |
| H13, H14 | unforgeable encryption, authenticated encryption | §2.8 |
| H15, H16 | collision resistance, second-preimage resistance | §2.6, §5.8 |
| H20 | signature unforgeability | §5.4 |
| H22 | key exchange against an eavesdropper | §4.5 |
| H23, H24 | CDH, DDH | §4.4 |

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
