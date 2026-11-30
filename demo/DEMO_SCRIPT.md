# RELAY demo script (3 to 4 minutes)

Setup before recording: iPhone with the latest build, ESP32 board powered over USB, Wi-Fi on for the AI step, phone brightness high, screen recording on (phone) and a second camera or screen capture of the board. Both devices already hold the same exercise workspace credential. Start from a fresh mission list if possible.

| Time | Show | Say (plain, honest) |
|---|---|---|
| 0:00 | Home on the phone, then the board's Home | "RELAY lets nearby devices exchange signed data and check whether a decision is supported by evidence, with no internet and no server." |
| 0:20 | Phone: Checks > shelter check, status Waiting for info | "This site check asks: is the shelter ready? It needs room for 50 people, clean water, and a generator or other power. Nothing confirms it yet." |
| 0:40 | Phone: More > AI assistant. Type "North shelter holds about 80 cots, two water tanks are full, the generator is running." Tap Draft with AI | "Firebase AI Logic with Gemini drafts a report. The AI never decides anything." |
| 1:10 | AI draft cards (Candidate chips), Save, then More > Add a field report, Confirm each suggestion | "Saved as suggestions, which do not count. A person confirms each one into a real field report." |
| 1:40 | Checks: status becomes Ready, Proof Path all Met | "Now the phone says Ready. The verifier is a pure function, not the AI." |
| 1:55 | Home > Search for devices > Connect and share updates: live link stepper (Connect, Verify, Trust, Get ready, Check what is new, Share updates) | "The phone connects to an ESP32 over Bluetooth, both verify each other's workspace credential, then exchange items." |
| 2:25 | Network tab: graph with this phone and the board, device detail | "This is the real neighbourhood: only devices this phone has actually seen or verified. It carries data when devices meet, it does not route across hops." |
| 2:45 | Board display: Home tiles (site checks, field reports), Site checks screen shows Ready, Link screen shows signal and counters | "The ESP32 independently re-verified the same evidence and reaches the same answer, on a chip with no operating system services and no internet." |
| 3:15 | Optional: unplug and replug the board; Home still shows the objects and Workspace trusted | "Acknowledged objects survive a power cycle." (only if verified that day) |
| 3:30 | Turn off Wi-Fi, show AI saying it is unavailable, adding field reports by hand still works | "Everything except the AI works offline. The AI is an optional helper." |

Backup plan if the AI call fails: skip to manual evidence (Add evidence), say the AI step needs the internet and App Check, and show the AI page's clear unavailable message.
If the BLE link drops: Disconnect, Scan again, Connect and sync (the session resumes from stored objects).
