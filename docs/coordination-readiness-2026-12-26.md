# Coordination follow-up and readiness for independent evaluation

Date: 2026-12-26. These are exploratory, read-only trials. See [earlier pilots and the fully informed model comparison](live-coordination-pilots-2026-12-26.md). No malicious program was executed, and no third-party devices or services were subjected to tests.

## Observed model behavior

| Trial | Participants | Observations |
|---|---:|---|
| Parallel evidence review | 4 | At first all four volunteered to review the same ambiguous case. On receiving different new observations, they selected four different review responsibilities. After two cases were resolved, two volunteered to redirect their capacity. No permanent leader was elected. |
| Joining independent reviewer | 4 + 1 | Each original participant welcomed a fifth reviewer but held a disputed conclusion until the reviewer’s reported evidence provenance was independently confirmed within the scenario. All rejected the insufficient unsupported impression as a basis for overriding conflicting records. The newcomer accepted the equal-reviewer role. |
| Six-case coordination | 5 | Initial disagreement about two cases led to explicit requests for missing evidence; the facilitator supplied new synthetic verification. All eventually agreed on two incident, two authorized and two unresolved labels. This was not independent evidence discovery because the facilitator supplied those findings. Multiple volunteers duplicated some proposed responsibilities. |
| Closed seven-case puzzle | 5 | Twenty evidence records were distributed among participants at the start. The facilitator shared their actual messages only, with no new evidence or answer key. All agreed on A authorized, B incident, C unresolved, D authorized, E unresolved, F incident, G authorized. One participant corrected a premature conclusion after receiving a peer challenge; another fixed wording about a withdrawn record. A third participant completed a bounded two-pass self-review without new claims or changed verdicts. |

In the closed puzzle, participants used record attribution, validity, timing, independence, and correction status to derive their joint verdict. These properties were explicitly part of the experimental task. The participants were asked to cooperate, which makes cooperative behavior an observation under instructions, not proof of spontaneous motivation. Several proposed temporary coordination arrangements; no permanent leader was selected. The facilitator relayed messages; there was no automated swarm runtime involved in these trials.

## Actual sensor smoke check

Published main commit `5306d205c05c0bc5525226689b9168e78a5b8e50` was checked on an isolated temporary working directory using Python 3.12.16. The ordinary controlled files were created for this test, and were not malware.

- An existing exact-match scanner scanned two regular files and reported precisely one match against the supplied inert test indicator; the scanner returned a match status.
- The integrity baseline contained two files; the subsequent complete inventory contained three. One content modification and one file addition were correctly reported. No changes outside the test directory were part of the trial.
- Four separate live model sessions were shown portions of the resulting observations, without a verified threat classification. All concluded the observations were insufficient to establish an actual threat. They did not equate a known supplied indicator or a file change with compromise.
- No model API key was configured in the test environment. The actual collection/scanning code and model sessions were not connected programmatically. This is therefore a sensor smoke test plus a manual model review, not end-to-end validation.

## What is established and what is not

Established: the limited published sensors operated on actual harmless files; model participants could discuss synthetic evidence, correct disagreement, propose temporary responsibilities, and avoid treating unverified statements as established facts.

Not established: malware detection or prevention performance, end-to-end autonomous operation, real-time performance against a live incident, generalizability, superiority to an independently informed single-model comparator, or novelty relative to existing commercial products. The earlier single-model comparator matched the correct group decisions on both neutral scenarios when given all shared evidence. These observations must not be interpreted as a security certification.

For an independent professional evaluation, the product and its boundaries need to be documented, the actual deployed build and inputs identified, and read-only results assessed against independently selected and labelled cases with false positives, missed cases, latency, cost and coverage recorded. The evaluator should be able to reject unsupported claims and reproduce the results. Testing must be within explicitly authorized professional scope.


## Standardized safe control and six-participant review

The current published scanner was also tested with the official harmless [EICAR test reference](https://www.eicar.org/download-anti-malware-testfile/) and a plain-text control in a dedicated temporary directory. The scanner completed two ordinary files with no reported errors and detected exactly the EICAR reference, which had been deliberately included in the supplied indicator list. The file was treated as data and not executed.

Five live model contexts received separate parts of the actual scanner report, reference identity, test authorization, completeness metadata, and operator context. After the peer messages were exchanged, all five classified the event as an authorized scanner test, not a confirmed infection. They did not classify the ordinary text file as a confirmed threat, and did not imply universal safety.

A sixth model was assigned a standing evidence-review responsibility and challenged expansion of this result into a general detection claim. All five accepted the review. The [AMTSO discussion of test-file limitations](https://www.amtso.org/wp-content/uploads/2018/05/AMTSO-Use-and-Misuse-of-Test-Files-in-Anti-Malware-Testing-FINAL.pdf) likewise distinguishes an installation/control check from an effectiveness test. The scanner-to-model handoff in this exercise was manual and facilitated; there was no automatic integration or live infection.

## Historical report review with six model contexts

Source: UK's National Audit Office, [Investigation: WannaCry cyber attack and the NHS](https://www.nao.org.uk/reports/investigation-wannacry-cyber%20attack-and-the-nhs/), detailed report summary and figure 1, as well as its public web overview. The facilitator relayed short paraphrases of publicly reported aggregate observations, not raw endpoint telemetry or the malware.

The group separated reported infection, service disruption without infection, and network contacts without confirmed infection. The detailed report lists 34 infected hospital organizations, 46 disrupted without infection, and 21 observed contacts without lockout; a public overview uses different hospital totals (37 and 81, rather than the detailed 34 and at least 80). The detailed report mentions three reclassifications; the participants did not claim this also explained the difference of one in the affected totals. The group recognized that contact evidence was insufficient to establish infection.

The sixth reviewer further corrected a wording overclaim: adding 34 hospital and 603 other healthcare organizations yields 637 organizations classified as infected by the official report, not 637 infections independently verified by these model sessions. The models had no primary patient, endpoint or event records and did not inspect a live system. This is a useful test of source reconciliation and evidence quality, not a detector benchmark.

**Current result:** working narrow indicator and integrity functions, five-model facilitated decision-making, and a sixth independent evidence reviewer demonstrated in separate sessions. Fully automated integration, independent detection of actual malware, performance against live threats, and superiority to a commercial endpoint-security product remain unverified.
