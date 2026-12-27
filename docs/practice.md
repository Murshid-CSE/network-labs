# Explain the evidence

Try each question before expanding the answer. Then reproduce one result and identify a different observation that would change the diagnosis.

### 1. Why does frame 4 start at relative sequence 1?

<details>
<summary>Check against the TCP capture</summary>

The client’s SYN consumes one sequence number. Its pure ACK does not consume another. The first TLS bytes therefore start at relative sequence 1. Compare the byte lengths in [frames 3 and 4](../evidence/tcp/observed.json).

</details>

### 2. What would you check if a server sent both replies but the client received neither?

<details>
<summary>Check against the routing evidence</summary>

Trace the return path. At the server, check the default gateway. At the core, look up the client IP. In [the broken state](../evidence/routing/observed.json) the core has no matching route. If the server had received zero requests, inspect the forward path first.

</details>

### 3. How could the same fault escape a routine ping check?

<details>
<summary>Check the primary and backup</summary>

The preferred path can cover up a missing backup. Withdrawing the primary exercises the backup in both directions. The lab’s [second and fourth states](routing.md) show what changes.

</details>

### 4. Which query proves the cache was used?

<details>
<summary>Check the two UDP ports</summary>

[Frames 5 and 6](dns.md) show a question and answer on port 1053 with no intervening traffic to port 5300. The TTL decreased and the upstream query counter stayed unchanged.

</details>

### 5. Does a pending TCP socket imply that the server process crashed?

<details>
<summary>Check the socket and counter</summary>

The [listener stayed open](linux.md) and a specific filter rule counted one dropped SYN. Seeing one SYN without a response would leave multiple possible explanations.

</details>

### 6. Which three observations prove that the router returned to its previous state?

<details>
<summary>Check the snapshots</summary>

Compare [interface state, neighbor entries and routes](automation.md) before the change and after restoration. These are the three observed properties. A successful SSH session alone establishes none of them.

</details>
