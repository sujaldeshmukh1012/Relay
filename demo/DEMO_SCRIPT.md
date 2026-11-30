# RELAY demo script (3 to 4 minutes)

Setup before recording: iPhone with the latest build, ESP32 board powered over USB, Wi-Fi on for the AI step, phone brightness high, screen recording on (phone) and a second camera or screen capture of the board. Both devices already hold the same exercise workspace credential. Start from a fresh mission list if possible.

| Time | Show | Say (plain, honest) |
|---|---|---|
| 0:00 | Home on the phone, then the board's Home | "RELAY lets nearby devices exchange signed data and check whether a decision is supported by evidence, with no internet and no server." |
| 0:20 | Phone: Missions > demo mission, verdict Incomplete | "This mission asks: is the shelter ready? It needs capacity of at least 50, water, and a generator or alternate power. Nothing proves it yet." |
| 0:40 | Phone: More > AI assistant. Type "North shelter holds about 80 cots, two water tanks are full, the generator is running." Tap Draft with AI | "Firebase AI Logic with Gemini drafts the observations. The AI is never authoritative." |
| 1:10 | AI draft cards (Candidate chips), Save, then More > Add evidence, Validate each candidate | "Saved as candidates, which cannot satisfy a mission. A person validates each one into a real signed observation." |
| 1:40 | Missions: verdict becomes Supported, Proof Path all Met | "Now the phone's verifier says Supported. The verifier is a pure function, not the AI." |
| 1:55 | Home > Scan > Connect and sync: live link stepper (Link, Identity, Trust, Limits, Contents, Exchange) | "The phone connects to an ESP32 over Bluetooth, both verify each other's workspace credential, then exchange signed objects." |
| 2:25 | Mesh tab: graph with this phone and the board, device detail | "This is the real neighbourhood: only devices this phone has actually seen or verified. It carries data when devices meet, it does not route across hops." |
| 2:45 | Board display: Home tiles (missions, evidence), Missions screen shows Supported, Link screen shows signal and counters | "The ESP32 independently re-verified the same evidence and reaches the same answer, on a chip with no operating system services and no internet." |
| 3:15 | Optional: unplug and replug the board; Home still shows the objects and Workspace trusted | "Acknowledged objects survive a power cycle." (only if verified that day) |
| 3:30 | Turn off Wi-Fi, show AI saying it is unavailable, manual evidence still works | "Everything except the AI works offline. The AI is an optional helper." |

Backup plan if the AI call fails: skip to manual evidence (Add evidence), say the AI step needs the internet and App Check, and show the AI page's clear unavailable message.
If the BLE link drops: Disconnect, Scan again, Connect and sync (the session resumes from stored objects).
