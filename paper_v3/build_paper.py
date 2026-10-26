# -*- coding: utf-8 -*-
"""Builds the PRJ_112 IEEE conference paper, v3 (A4, two columns).

Usage:  python paper_v3/build_paper.py
Output: paper_v3/PRJ_112_IEEE_Paper_v13.docx

Layout follows the IEEE conference template (A4): Times New Roman, 10 pt
body, two 8.86 cm columns with a 0.42 cm gap, margins 1.9 cm top, 4.3 cm
bottom, 1.43 cm left and right.

Citations are written as [@key] and numbered automatically in order of
first appearance, so the reference list can never drift out of order.
Text markup: {i}..{/i} italic, {b}..{/b} bold, {sub}..{/sub}, {sup}..{/sup}.
"""
import os
import re

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt

HERE = os.path.dirname(os.path.abspath(__file__))
FIG = os.path.join(HERE, "figures")
OUT = os.path.join(HERE, "PRJ_112_IEEE_Paper_v13.docx")

PAGE_W, PAGE_H = 21.0, 29.7
M_TOP, M_BOTTOM, M_SIDE = 1.9, 4.3, 1.43
COL_GAP = 0.42
COL_W = (PAGE_W - 2 * M_SIDE - COL_GAP) / 2          # 8.86 cm
J = WD_ALIGN_PARAGRAPH.JUSTIFY
C = WD_ALIGN_PARAGRAPH.CENTER
L = WD_ALIGN_PARAGRAPH.LEFT

# ==========================================================================
# references (key -> IEEE entry); numbered by first citation
# ==========================================================================
REFS = {
    "rfc1035": 'P. Mockapetris, "Domain names — Implementation and '
               'specification," RFC 1035, IETF, Nov. 1987.',
    "notos": 'M. Antonakakis, R. Perdisci, D. Dagon, W. Lee, and N. Feamster, '
             '"Building a dynamic reputation system for DNS," in {i}Proc. 19th '
             'USENIX Security Symp.{/i}, 2010.',
    "exposure": 'L. Bilge, E. Kirda, C. Kruegel, and M. Balduzzi, "EXPOSURE: '
                'Finding malicious domains using passive DNS analysis," in '
                '{i}Proc. Network and Distributed System Security Symp. '
                '(NDSS){/i}, 2011.',
    "kopis": 'M. Antonakakis, R. Perdisci, W. Lee, N. Vasiloglou II, and '
             'D. Dagon, "Detecting malware domains at the upper DNS '
             'hierarchy," in {i}Proc. 20th USENIX Security Symp.{/i}, 2011.',
    "pleiades": 'M. Antonakakis, R. Perdisci, Y. Nadji, N. Vasiloglou, '
                'S. Abu-Nimeh, W. Lee, and D. Dagon, "From throw-away traffic '
                'to bots: Detecting the rise of DGA-based malware," in '
                '{i}Proc. 21st USENIX Security Symp.{/i}, 2012.',
    "griffioen": 'H. Griffioen, T. Booij, and C. Doerr, "Quality evaluation of '
                 'cyber threat intelligence feeds," in {i}Applied Cryptography '
                 'and Network Security (ACNS){/i}, Lecture Notes in Computer '
                 'Science, vol. 12147. Cham, Switzerland: Springer, 2020, '
                 'pp. 277–296.',
    "predator": 'S. Hao, A. Kantchelian, B. Miller, V. Paxson, and N. Feamster, '
                '"PREDATOR: Proactive recognition and elimination of domain '
                'abuse at time-of-registration," in {i}Proc. ACM SIGSAC Conf. '
                'Computer and Communications Security (CCS){/i}, 2016.',
    "rfc9082": 'S. Hollenbeck and A. Newton, "Registration Data Access '
               'Protocol (RDAP) query format," RFC 9082, IETF, Jun. 2021.',
    "rfc9083": 'S. Hollenbeck and A. Newton, "JSON responses for the '
               'Registration Data Access Protocol (RDAP)," RFC 9083, IETF, '
               'Jun. 2021.',
    "agten": 'P. Agten, W. Joosen, F. Piessens, and N. Nikiforakis, "Seven '
             'months’ worth of mistakes: A longitudinal study of '
             'typosquatting abuse," in {i}Proc. Network and Distributed '
             'System Security Symp. (NDSS){/i}, 2015.',
    "shalaginov": 'A. Shalaginov, K. Franke, and X. Huang, "Malware beaconing '
                  'detection by mining large-scale DNS logs for targeted '
                  'attack identification," {i}Int. J. Computer and Information '
                  'Engineering{/i}, World Academy of Science, Engineering and '
                  'Technology, 2016.',
    "rasheed": 'F. Rasheed and R. Alhajj, "STNR: A suffix tree based noise '
               'resilient algorithm for periodicity detection in time series '
               'databases," {i}Applied Intelligence{/i}, vol. 32, '
               'pp. 267–278, 2010.',
    "psl": 'Mozilla Foundation, "Public Suffix List." [Online]. Available: '
           'https://publicsuffix.org/ (pinned version 2026-10-07).',
    "urlhaus": 'abuse.ch, "URLhaus: Malware URL exchange." [Online]. '
               'Available: https://urlhaus.abuse.ch/ (snapshot of '
               '2026-09-21).',
    "sklearn": 'F. Pedregosa {i}et al.{/i}, "Scikit-learn: Machine learning in '
               'Python," {i}J. Machine Learning Research{/i}, vol. 12, '
               'pp. 2825–2830, 2011.',
    "rfc7766": 'J. Dickinson, S. Dickinson, R. Bellis, A. Mankin, and '
               'D. Wessels, "DNS transport over TCP — Implementation '
               'requirements," RFC 7766, IETF, Mar. 2016.',
    "rfc6891": 'J. Damas, M. Graff, and P. Vixie, "Extension mechanisms for '
               'DNS (EDNS(0))," RFC 6891, IETF, Apr. 2013.',
    "tranco": 'V. Le Pochat, T. Van Goethem, S. Tajalizadehkhoob, '
              'M. Korczyński, and W. Joosen, "Tranco: A research-oriented '
              'top sites ranking hardened against manipulation," in {i}Proc. '
              'Network and Distributed System Security Symp. (NDSS){/i}, 2019.',
    "rfc8484": 'P. Hoffman and P. McManus, "DNS queries over HTTPS (DoH)," '
               'RFC 8484, IETF, Oct. 2018.',
    "rfc7858": 'Z. Hu, L. Zhu, J. Heidemann, A. Mankin, D. Wessels, and '
               'P. Hoffman, "Specification for DNS over Transport Layer '
               'Security (TLS)," RFC 7858, IETF, May 2016.',
    "drichel": 'A. Drichel, U. Meyer, S. Schüppen, and D. Teubert, "Analyzing '
               'the real-world applicability of DGA classifiers," in {i}Proc. '
               '15th Int. Conf. Availability, Reliability and Security '
               '(ARES){/i}, ACM, 2020.',
    "cebere": 'B. Cebere, J. Flueren, S. Sebastián, D. Plohmann, and C. Rossow, '
              '"Down to earth! Guidelines for DGA-based malware detection," in '
              '{i}Proc. 27th Int. Symp. Research in Attacks, Intrusions and '
              'Defenses (RAID){/i}, 2024.',
    "phishpedia": 'Y. Lin {i}et al.{/i}, "Phishpedia: A hybrid deep learning '
                  'based approach to visually identify phishing webpages," in '
                  '{i}Proc. 30th USENIX Security Symp.{/i}, 2021.',
    "bouwman": 'X. Bouwman, H. Griffioen, J. Egbers, C. Doerr, B. Klievink, '
               'and M. van Eeten, "A different cup of TI? The added value of '
               'commercial threat intelligence," in {i}Proc. 29th USENIX '
               'Security Symp.{/i}, 2020, pp. 433–450.',
    "sivaguru": 'R. Sivaguru, J. Peck, F. Olumofin, A. Nascimento, and '
                'M. De Cock, "Inline detection of DGA domains using side '
                'information," {i}IEEE Access{/i}, vol. 8, pp. 141910–141922, '
                '2020.',
    "phishintention": 'R. Liu, Y. Lin, X. Yang, S. H. Ng, D. M. Divakaran, and '
                      'J. S. Dong, "Inferring phishing intention via webpage '
                      'appearance and dynamics: A deep vision based approach," '
                      'in {i}Proc. 31st USENIX Security Symp.{/i}, 2022, '
                      'pp. 1633–1650.',
    "phishreplicant": 'T. Koide, N. Fukushi, H. Nakano, and D. Chiba, '
                      '"PhishReplicant: A language model-based approach to '
                      'detect generated squatting domain names," in {i}Proc. '
                      'Annu. Computer Security Applications Conf. '
                      '(ACSAC){/i}, 2023.',
}

# ==========================================================================
# paper content: a flat list of blocks, rendered in order
# ==========================================================================
TITLE = ("An Intelligent DNS Filtering Proxy Integrating Threat Intelligence "
         "Feeds and Machine Learning for Malicious Domain Detection")
AUTHORS = [("V. Sharan", "sharanshakthii5@gmail.com", 1),
           ("Manish Kumar Reddy", "manishkumarreddychinnapu@gmail.com", 1),
           ("Pavan TS", "pavan.sidd2004@gmail.com", 1),
           ("Dr. Leelambika K. V.", "leelambika.kv@presidencyuniversity.in", 2)]
AFFILIATIONS = [
    (1, "School of Computer Science and Engineering, Presidency University, "
        "Bengaluru, Karnataka, India"),
    (2, "School of Computer Science and Engineering, Presidency University, "
        "Bengaluru, Karnataka, India (Faculty)"),
]

ABSTRACT = (
    "DNS filtering can stop a client from reaching a malicious host before "
    "any payload is exchanged, but every detection signal has its own blind "
    "spot. We present a filtering proxy for DNS over UDP and "
    "TCP that scores each query with six modules: threat-intelligence "
    "feeds, first-seen domain age, registration age from RDAP, typosquatting "
    "similarity, a logistic-regression classifier for algorithmically "
    "generated names, and query periodicity. A weighted mean combines the "
    "scores into ALLOW, FLAG, BLOCK or UNKNOWN, every term of the decision "
    "is stored as evidence, and enforcement is a separate step; in 300 "
    "enforced blocks no query reached the upstream resolver. On a "
    "720-domain synthetic benchmark the five original modules together "
    "reached a recall of only 0.029, below every single-module and "
    "leave-one-out configuration, because the mean divides a confident "
    "score by the weight of every quiet module. A real-world "
    "evaluation on 500 feed-listed and 500 Tranco-ranked domains shows the "
    "same dilution (recall 0.106 for the combined heuristics against 0.232 "
    "for registration age alone), identifies registration age as the most "
    "precise heuristic (precision 0.943 at a false-positive rate of 0.014), "
    "traces the classifier's apparent recall to a label-count artefact that "
    "a corrected model removes, and shows that 43% of the malicious domains "
    "are hosted on shared platforms where name-based heuristics cannot "
    "help. Re-combining the same module outputs with max or noisy-OR "
    "raises recall from 0.072 to about 0.41 but the false-positive rate "
    "from 0.002 to about 0.09, so neither rule is a free fix. Of 1,071 "
    "automated tests, 1,069 pass and 2 are skipped; filtering adds a "
    "median of 1.09 ms to a forwarded query on the original Linux host and "
    "1.20 ms when re-measured on the final code."
)
ACKNOWLEDGMENT = (
    "The authors thank the Presidency School of Computer Science and "
    "Engineering for its support. Claude (Anthropic), an AI assistant, was "
    "used to help draft and edit the text of this paper, to prepare "
    "Figs. 1–4, and to write the evaluation and plotting scripts. All "
    "experiments were run on the authors' implementation, every reported "
    "number was checked against the recorded results, and the authors take "
    "full responsibility for the content.")
KEYWORDS = ("DNS filtering, threat intelligence, RDAP, domain generation "
            "algorithm, typosquatting, DNS beaconing, risk aggregation, "
            "explainable security, ablation study")

B = []          # blocks


def H1(n, t): B.append(("h1", n, t))
def H2(n, t): B.append(("h2", n, t))
def P(t, indent=True): B.append(("p", t, indent))
def BUL(t): B.append(("bullet", t))
def EQ(t, n): B.append(("eq", t, n))
def FIG1(path, w, n, cap): B.append(("fig1col", path, w, n, cap))
def FIGW(path, w, n, cap): B.append(("figwide", path, w, n, cap))
def TAB(n, cap, headers, rows, widths, note=None, bold_rows=(),
        body_size=7.5):
    B.append(("table", n, cap, headers, rows, widths, note, bold_rows,
              body_size))
def ENUM(n, t): B.append(("enum", n, t))


# --------------------------------------------------------------- I
H1("I", "Introduction: Stopping Threats at the Resolver")
P("Nearly every connection a client makes starts with a DNS lookup "
  "[@rfc1035], which makes the resolver a cheap and early point at which "
  "to stop access to phishing pages, malware downloads and "
  "command-and-control servers. DNS-layer defences rely on one of two "
  "kinds of evidence. Reputation systems built on passive DNS or "
  "threat-intelligence (TI) feeds [@notos], [@exposure], [@kopis] report "
  "that a domain is known to be bad, and classifiers over lexical or "
  "behavioural features [@pleiades] estimate whether a name looks "
  "suspicious. A feed can list a domain only after someone has reported "
  "it, and new infrastructure does most of its damage before that happens "
  "[@exposure], while a lexical classifier answers one narrow question and "
  "knows nothing about the domain's age or history.")
P("Combining signals is the obvious remedy, yet the rule that combines "
  "them is seldom evaluated in its own right. We built a DNS filtering "
  "proxy to make that rule measurable. It places six detection "
  "signals behind one module interface, combines them with a weighted mean "
  "whose terms can be read one by one, stores the evidence for every "
  "decision, and keeps the policy verdict apart from the act of blocking. "
  "Its contribution is not a new detector but an integration in which "
  "the combination rule itself can be measured, compared with simpler "
  "rules, and explained decision by decision:")
BUL("{b}A modular filtering proxy{/b} for DNS over UDP and TCP with six "
    "detection modules (TI feeds, first-seen age, RDAP registration age, "
    "typosquatting, a domain-generation-algorithm (DGA) classifier and "
    "beaconing periodicity), fault isolation and a latency budget.")
BUL("{b}An explainable aggregation and enforcement design{/b} that leaves "
    "unavailable evidence out of the score instead of counting it as zero "
    "and can observe traffic before it is allowed to block.")
BUL("{b}A reproducible evaluation{/b}: a 720-domain synthetic ablation "
    "with a threshold sweep, a 1,000-domain real-world evaluation built from "
    "five public feeds and the Tranco ranking, a comparison of the weighted "
    "mean with max and noisy-OR, and per-module and end-to-end latency.")
BUL("{b}Findings{/b}: weighted-mean dilution and the simple weight "
    "condition behind it, the opposite failure of max and noisy-OR, "
    "registration age as the most precise real-world heuristic, a "
    "diagnosed artefact in the DGA classifier, and the limits of name-based "
    "heuristics on shared hosting platforms.")

# --------------------------------------------------------------- II
H1("II", "Prior DNS Defences and Their Gaps")
P("{i}Reputation from passive DNS.{/i} Notos [@notos] and EXPOSURE "
  "[@exposure] learned reputation scores from large passive-DNS "
  "collections, and Kopis [@kopis] moved the vantage point up to the "
  "authoritative hierarchy. Their scores come from models trained over "
  "many features. Our proxy gives up that modelling power for a fixed, "
  "declared weight per signal, so that each verdict can be traced back to "
  "its terms.")
FIGW("fig1_architecture.png", 16.6, 1,
     "System architecture. The query path (top) never waits on storage, "
     "the API or an RDAP lookup; dotted boxes are the data each module "
     "reads. Records are written only after the reply has been sent.")
P("{i}Feed quality.{/i} In a study of open TI feeds, Griffioen {i}et "
  "al.{/i} [@griffioen] reported wide variation in timeliness and "
  "accuracy, little overlap between feeds, and collateral blocking caused "
  "by loose parent-domain matching, and Bouwman {i}et al.{/i} [@bouwman] "
  "found almost no overlap between two commercial vendors and four open "
  "feeds. Our design answers each point: the age "
  "and size of every feed are stored with each decision, live mode "
  "consults five feeds, and a listing may never match at or above a "
  "public suffix (Section V-A).")
P("{i}Domain age.{/i} Malicious domains tend to be young [@exposure], "
  "[@kopis], and PREDATOR [@predator] showed that features available at "
  "registration time can flag abusive domains early. We use two ages: how "
  "long this resolver has seen a domain, and the registration date "
  "published through RDAP [@rfc9082], [@rfc9083].")
P("{i}Lexical signals.{/i} Agten {i}et al.{/i} [@agten] followed "
  "typosquatting of popular domains for seven months and found it common "
  "and long-lived; our checks are of the same kind. Recent phishing work "
  "looks beyond the name: Phishpedia [@phishpedia] matches brand logos in "
  "page screenshots, PhishIntention [@phishintention] also checks whether a "
  "page asks for credentials, and PhishReplicant [@phishreplicant] finds squatting "
  "names that contain no brand at all, which a fixed brand list cannot "
  "see (Section IX-D). Detecting generated names from lexical features is "
  "established practice [@pleiades], but its transfer to real traffic is "
  "fragile: Drichel {i}et al.{/i} [@drichel] examined how DGA classifiers "
  "behave on real-world data, Sivaguru {i}et al.{/i} [@sivaguru] showed that "
  "name-only classifiers can be evaded and added DNS side information, and "
  "Cebere {i}et al.{/i} [@cebere] reviewed 38 "
  "DGA detection papers against nine practical assumptions and found that "
  "most rest on a fragile basis. The label-count artefact of Section IX-E is a "
  "concrete case.")
P("{i}Periodicity.{/i} Shalaginov {i}et al.{/i} [@shalaginov] searched "
  "large DNS logs for periodic check-ins using the STNR algorithm "
  "[@rasheed]. Our beaconing module rests on the same idea, regular gaps "
  "between queries, with a closed-form score.")
P("Each of these systems studies or contributes a single signal, and none "
  "separates the verdict from enforcement or stores a per-decision trace. "
  "Our proxy supplies the layer around them: one interface for unlike "
  "signals, an evaluation in which any signal can be removed or tested "
  "alone, and a hard split between deciding and enforcing. Their "
  "non-public datasets rule out a numerical comparison.")

# --------------------------------------------------------------- III
H1("III", "Research Questions and Design Requirements")
P("We ask three research questions. {b}RQ1:{/b} Does combining TI, domain "
  "age, registration age, typosquat, DGA and beaconing evidence under a "
  "transparent weighted mean detect more than any single signal, and if "
  "not, why? {b}RQ2:{/b} Do the aggregation behaviours observed on a "
  "controlled synthetic benchmark persist on a real-world domain set using "
  "source-derived labels? {b}RQ3:{/b} "
  "How much latency does filtering add, per module and end to end?")
P("Four requirements shape the design. {b}R1 (data minimisation):{/b} "
  "store no more about a client than the analysis needs. {b}R2 (explicit "
  "failure policy):{/b} whether an unassessed query is blocked is a "
  "fail-open or fail-closed setting chosen by the operator. {b}R3 (fault "
  "isolation):{/b} a module that raises, returns an invalid score or "
  "overruns its time budget is recorded and excluded, and can never fail "
  "the query. {b}R4 (bounded query path):{/b} while the client waits, "
  "nothing is written to storage and no network call is made other than "
  "the upstream resolution.")

# --------------------------------------------------------------- IV
H1("IV", "Architecture of the Proxy")
P("Fig. 1 shows the components. A query arrives over UDP or TCP, is "
  "parsed, and its context is handed to every enabled module. Each module "
  "returns a score in [0, 1] with structured evidence, or a typed status "
  "saying why it could not judge the name. The aggregator turns the usable "
  "scores into a policy verdict, and a separate enforcement step decides "
  "whether to answer locally or forward upstream. The decision and its "
  "evidence reach an asynchronous writer only after the reply has left; "
  "the writer stores them in SQLite, and a FastAPI backend serves them to "
  "a web console.")
P("Two pinned configurations exist (Table I). {i}Reference mode{/i} "
  "reproduces the controlled study: five modules, the plain weighted mean "
  "and the original DGA model. {i}Live mode{/i} adds the RDAP module, five "
  "live feeds, Public Suffix List (PSL) handling and the corrected DGA "
  "model, and makes a feed listing decisive (Section VI-B). All synthetic "
  "and latency results below come from reference mode; re-running all 14 "
  "ablation arms after the live-mode changes reproduced them exactly.")
TAB("I", "Reference and Live Configurations",
    ["Aspect", "Reference mode", "Live mode"],
    [["Modules", "five (all but RDAP)", "all six"],
     ["TI source", "pinned URLhaus snapshot", "5 public feeds, hourly"],
     ["Aggregation", "weighted mean (3)", "(3), TI listing decisive"],
     ["Names", "last two labels", "Public Suffix List"],
     ["DGA model", "v1 (10 features)", "v2 (9 features)"],
     ["Used for", "synthetic, latency results", "deployment, Figs. 2–3"]],
    [1.65, 3.55, 3.4])

# --------------------------------------------------------------- V
H1("V", "The Six Detection Modules")
P("All modules share one interface. Given a query context (name, type, "
  "pseudonymised client identifier and timestamp), a module returns a "
  "score in [0, 1] and an evidence dictionary, or raises a typed "
  "{i}unavailable{/i} exception when it has nothing to judge. Table II "
  "lists the modules and their weights.")
TAB("II", "Detection Modules and Weights",
    ["Module", "Input", "Method", "w"],
    [["TI", "feed indicators", "exact / parent match", "1.0"],
     ["NRD", "first-seen store", "linear age decay", "0.4"],
     ["RDAP", "registration date", "linear age decay", "0.5"],
     ["Typosquat", "brand list", "edit distance, confusables, keywords",
      "0.5"],
     ["DGA", "queried label", "logistic regression", "0.5"],
     ["Beaconing", "query history", "regularity × confidence × "
      "burst", "0.5"]],
    [1.5, 2.25, 4.2, 0.65])
H2("A", "Site Boundaries and Feed Matching")
P("Several modules need the {i}registrable{/i} part of a name. Keeping the "
  "last two labels fails under multi-label suffixes ({i}x.co.uk{/i} gives "
  "{i}co.uk{/i}) and on hosting platforms ({i}site.pages.dev{/i} gives "
  "{i}pages.dev{/i}), so live mode implements the PSL algorithm [@psl] "
  "over a pinned copy of the list. The typosquat module then sees the "
  "label the site owner chose, the first-seen store tracks each site "
  "separately, and RDAP is asked about the ICANN registration rather than "
  "a suffix.")
P("The TI module checks the queried name and its registrable parents. "
  "Reference mode reads a pinned snapshot of the abuse.ch URLhaus export "
  "[@urlhaus]. Live mode refreshes, every hour, five feeds that need no "
  "account (Phishing.Database, the malware-filter mirrors of URLhaus and "
  "of its phishing list, Phishing Army and OpenPhish); their per-feed "
  "counts summed to 578,970 indicators on 15 October 2026. Lookup tries "
  "the exact name, then shorter parents, and stops before a public "
  "suffix, so one listed {i}pages.dev{/i} subdomain cannot block the whole "
  "platform. A match scores 1.0 and no match 0.0. The feed's size, age and "
  "staleness go into every evidence row, which keeps a feed outage "
  "distinguishable from a clean result [@griffioen].")
H2("B", "Two Measures of Domain Age")
P("The NRD module measures how long ago this resolver first saw a domain "
  "and labels its evidence {i}age_source = first_seen{/i}, because this is "
  "observation age, not registration age. The score falls linearly from 1 "
  "at 7 days to 0 at 30 days. Until the resolver itself has been running "
  "for 7 days, a cold-start guard returns 0 rather than 1; without it a "
  "new resolver would treat the whole Internet as new.")
P("RDAP [@rfc9082], [@rfc9083], the successor to WHOIS, supplies the "
  "actual registration date. With registration age {i}a{/i}, a {i}new{/i} "
  "bound {i}T{/i}{sub}n{/sub} = 30 days and an {i}established{/i} bound "
  "{i}T{/i}{sub}e{/sub} = 365 days, the RDAP score is")
EQ("{i}s{/i}{sub}rdap{/sub} = min(1, max(0, ({i}T{/i}{sub}e{/sub} − "
   "{i}a{/i}) / ({i}T{/i}{sub}e{/sub} − {i}T{/i}{sub}n{/sub})))", 1)
P("so a domain younger than about 197 days scores at least 0.5. To respect "
  "R4, the lookup never runs on the query path. The first query for a "
  "domain starts a background lookup and reports "
  "{i}RegistrationPending{/i}, which is left out of the aggregate; later "
  "queries read a cache that holds answers for seven days and failures for "
  "one hour. Only the registrable domain is ever sent to the RDAP service; "
  "host names, client details, internal names and IP literals never are. "
  "With the PSL, a site on a shared "
  "platform yields {i}RegistrationShared{/i} (cannot assess) instead of "
  "the platform's own, misleadingly old, date.", False)
H2("C", "Brand-Impersonation Checks")
P("For each configured brand, the typosquat module inspects every label "
  "of the name and scores several independent checks: transposition or "
  "confusable characters such as 0/o, 1/l and rn/m (0.85); edit distance "
  "1, 2 or 3, the last only for brands longer than eight characters "
  "(0.90, 0.70, 0.50); the brand plus a suspicious keyword such as "
  "{i}login{/i} or {i}verify{/i} (0.75); the brand to the left of an "
  "unrelated registrable domain (0.60); and the brand contained with "
  "nothing else firing (0.40). The module returns the best check, plus "
  "0.15 when two or more fire, capped at 1, and returns 0 for the brand's "
  "own domain. Live mode configures ten brands.")
H2("D", "Generated-Name Classifier")
P("The DGA module is a logistic regression trained offline with "
  "scikit-learn [@sklearn] on lexical features of the registrable label: "
  "length; digit, vowel, consonant and unique-character ratios; Shannon "
  "entropy; longest consonant and digit runs; and hyphen count. The first "
  "model (v1) also used the number of labels in the name. The model is "
  "exported to JSON, and the training script checks that the exported "
  "coefficients reproduce the library's probabilities, so inference needs "
  "only standardisation, a dot product and a sigmoid. The output measures "
  "how generated a label looks, not how malicious the domain is. "
  "Section IX-E explains why v1's label-count feature failed on real "
  "names and how v2, which drops it and finds the label with the PSL, "
  "fixes the failure.")
H2("E", "Query Periodicity")
P("Beaconing is the only behavioural module. It reads the times at which "
  "the queried name was seen in the last hour of stored history, needs at "
  "least four observations, and computes")
EQ("{i}s{/i}{sub}beacon{/sub} = {i}r{/i} · {i}c{/i} · {i}b{/i}", 2)
P("where the regularity {i}r{/i} = 1/(1 + CV) uses the coefficient of "
  "variation CV of the gaps between queries, the confidence {i}c{/i} grows "
  "linearly to 1 at eight gaps, and the burst factor {i}b{/i} = min(1, "
  "mean gap / 5 s) damps rapid bursts, which are regular without being "
  "beacons. The evidence always notes that periodic traffic is not proof "
  "of malware, since update agents and time clients also poll on a "
  "schedule.", False)

# --------------------------------------------------------------- VI
H1("VI", "Combining Scores and Acting on Them")
H2("A", "The Weighted-Mean Verdict")
P("Let {i}R{/i} be the set of module results with status {i}ok{/i}, and "
  "let {i}s{/i}{sub}i{/sub} and {i}w{/i}{sub}i{/sub} be the score and "
  "weight of module {i}i{/i}. The aggregate score is")
EQ("{i}S{/i} = Σ{sub}i∈R{/sub} {i}w{/i}{sub}i{/sub}"
   "{i}s{/i}{sub}i{/sub} / Σ{sub}i∈R{/sub} {i}w{/i}{sub}i{/sub}", 3)
P("Results with any other status ({i}unavailable{/i}, {i}error{/i}, "
  "{i}disabled{/i} or {i}skipped{/i}) are left out of both sums, so a "
  "failing module cannot drag the score down. If modules are registered "
  "but none returned {i}ok{/i}, the verdict is UNKNOWN, which is a "
  "different statement from ALLOW; if every contributing weight is zero, "
  "the verdict is ALLOW by explicit operator choice. Otherwise "
  "{i}S{/i} ≥ 0.80 gives BLOCK, {i}S{/i} ≥ 0.50 gives FLAG and "
  "lower scores give ALLOW (Table III). The weights are declared, "
  "not fitted. TI weighs most because a listing is an explicit "
  "third-party assertion, and NRD least because most young domains are "
  "benign.", False)
TAB("III", "Aggregation Configuration (Defaults)",
    ["Parameter", "Value"],
    [["Weights", "TI 1.0, NRD 0.4, others 0.5"],
     ["Sum of weights, five modules", "2.9"],
     ["FLAG / BLOCK thresholds", "0.50 / 0.80"],
     ["Module time budget", "50 ms per query"],
     ["fail_mode", "open"],
     ["Block response", "NXDOMAIN (sinkhole, REFUSED)"]],
    [4.2, 4.4])
H2("B", "When One Signal Is Outvoted")
P("One property of (3) explains most of our results. Suppose module "
  "{i}j{/i} scores 1 and every other module in {i}R{/i} scores 0, the "
  "usual case for a signal that fires alone. Then {i}S{/i} = "
  "{i}w{/i}{sub}j{/sub} / Σ{sub}i∈R{/sub} {i}w{/i}{sub}i{/sub}, and "
  "the domain is flagged only if")
EQ("{i}w{/i}{sub}j{/sub} ≥ Σ{sub}i∈R, i≠j{/sub} "
   "{i}w{/i}{sub}i{/sub}", 4)
P("that is, only if the module outweighs all other contributing modules "
  "together; blocking needs four times their combined weight. None of the "
  "five default weights meets (4): TI alone reaches 1.0/2.9 ≈ 0.34 "
  "and a 0.5-weight module 0.5/2.9 ≈ 0.17, and with RDAP added the "
  "values fall to 0.29 and 0.15. A module that scores 0 is therefore not "
  "neutral; it counts as evidence of absence and enters the denominator. "
  "Live mode accordingly offers a {i}decisive{/i} TI option, in which a "
  "feed score of 1 sets {i}S{/i} = 1 and the explanation records the "
  "override, because a listing is an assertion rather than a hint. The "
  "heuristic modules are still averaged as in (3), and the option was not "
  "used in any experiment reported here.", False)
H2("C", "Separating Enforcement from the Verdict")
P("Enforcement is a separate stage, visible as its own panel in "
  "Fig. 2(a). A query {i}would be "
  "blocked{/i} if its verdict is BLOCK, or if it is UNKNOWN and "
  "{i}fail_mode{/i} is {i}closed{/i} (R2), but it {i}is{/i} blocked only "
  "when enforcement is also enabled; otherwise it is forwarded and "
  "recorded as an observed detection, so the system can be watched before "
  "it is trusted to interrupt traffic. A blocked query is answered locally "
  "with NXDOMAIN by default (or a sinkhole address or REFUSED) and never "
  "sent upstream. An operator allowlist forces ALLOW for listed domains, "
  "while the detectors' verdict is still stored beside the override.")

# --------------------------------------------------------------- VII
H1("VII", "Building and Running the Proxy")
H2("A", "Resolver Path over UDP and TCP")
P("The proxy is written in Python. It parses messages defensively "
  "(FORMERR for malformed input), gives each upstream query a fresh 16-bit "
  "identifier from a cryptographic generator, accepts only a reply that "
  "matches the outstanding question, and returns SERVFAIL on an upstream "
  "timeout, which protects the upstream leg against off-path spoofing. It "
  "also serves TCP on the same port with the length prefix of RFC 1035 "
  "[@rfc1035], several queries per connection, a 10 s idle timeout and at "
  "most 64 connections, following RFC 7766 [@rfc7766]. A truncated "
  "upstream reply is retried over TCP, and a reply larger than the "
  "client's advertised size (512 bytes, or its EDNS(0) size [@rfc6891]) "
  "is truncated so that the client retries over TCP. Both transports share "
  "one decision path, and each phase is timed separately, so the cost of "
  "filtering can be told apart from the cost of resolution.")
H2("B", "Evidence Storage and Client Pseudonyms")
P("A background batching writer stores each decision in SQLite after the "
  "reply has been sent, and a storage error never affects resolution "
  "(R4). The schema has four tables: "
  "{i}queries{/i} (time, client pseudonym, name, type, transport and "
  "per-phase latency), {i}decisions{/i} (score, verdict, response code and "
  "a JSON explanation), {i}evidence{/i} (one row per module per decision "
  "with score, features, latency and status) and {i}feed_state{/i}. Client "
  "addresses are never stored. The pseudonym is a salted SHA-256 digest "
  "truncated to 16 hexadecimal characters (R1); this is pseudonymisation, "
  "not anonymisation, because the IPv4 space is small enough to enumerate "
  "if the salt leaks.")
H2("C", "Backend, Console and Sign-In")
P("The FastAPI backend serves stored decisions with their evidence, "
  "summary statistics, a mode endpoint for ablation, and a {i}lookup{/i} "
  "endpoint that scores a domain, without sending or enforcing anything, "
  "using an engine built exactly like the proxy's. An {i}alerts{/i} "
  "endpoint lists pseudonymised clients that reached at least three "
  "distinct BLOCK or FLAG domains within an hour, as an infected host "
  "would. The console is plain HTML, "
  "CSS and JavaScript with no external script. Passwords are hashed with "
  "PBKDF2-HMAC-SHA256 at 480,000 iterations, and a login issues a 256-bit "
  "opaque server-side token in an HttpOnly, SameSite=Strict cookie; the "
  "console can be served over HTTPS from a local, name-constrained "
  "certificate authority. A launcher sets every variable that fixes the "
  "mode, feed, aggregation rule, name handling and model, and the "
  "real-world runner refuses dataset files whose SHA-256 checksums differ "
  "from the recorded ones.")
FIGW("fig3_console_panels.png", 16.6, 2,
     "The proxy console in live mode (23 October 2026). (a) Counters, "
     "activity list and the investigation of decision 21, a feed-listed "
     "phishing domain blocked with all six modules reporting; the bar shows "
     "each module's weighted share against the flag (0.5) and block (0.8) "
     "thresholds. (b) The “Check a domain” lookup scoring a "
     "brand-impersonation name. (c) The configuration panel with one switch "
     "per module.")
H2("D", "A Live Session on the Console")
P("Figs. 2 and 3 come from a short live-mode session on a Windows laptop "
  "on 23 October 2026, with 1.1.1.1 as upstream resolver and 545,508 feed "
  "indicators loaded (578,970 on 15 October; the lists change hourly). "
  "Twenty-one queries were sent: ordinary sites, a "
  "typosquat, a random-looking name, and the feed-listed phishing domain "
  "{i}casynergyhigh.com{/i}, queried five times at irregular intervals so "
  "that RDAP and beaconing had data by the last query.")
FIG1("fig4_evidence_panels.png", 7.8, 3,
     "Evidence for the blocked query. (a) The RDAP card: registration date, "
     "age and the two bounds of (1). (b) The client receives a local "
     "NXDOMAIN in 2 ms with no upstream call, and the stored record keeps "
     "every module's score × weight term (excerpt of the tool output).")
P("{i}Console (Fig. 2).{/i} Panel (a) is the main view: counters, the "
  "activity list with one row per decision, and the investigation of the "
  "selected decision, which opens with a one-sentence explanation "
  "generated from the evidence, then shows each module's weighted share of "
  "the score and the enforcement outcome. For the last query TI matched the "
  "name on the Phishing Army feed and RDAP dated its registration, so the "
  "query was blocked. Panel (b) is the lookup, which scores any name "
  "without sending a packet: {i}paypal-login-verify.com{/i} triggers the "
  "brand-plus-keyword check (0.75), yet the mean over four usable modules "
  "leaves it at 0.156 and it is allowed. Panel (c) lists the active "
  "modules, thresholds and failure policy, with one switch per module for "
  "ablation.")
P("{i}Evidence (Fig. 3).{/i} Panel (a) is one of the six evidence cards: "
  "RDAP found a registration on 28 April 2026, 177.6 days earlier, which "
  "(1) maps to 0.56. Panel (b) shows the same query from the client and "
  "from storage. The listed domain is answered locally with NXDOMAIN while "
  "an ordinary name is resolved upstream, and the record lists all six "
  "modules with status {i}ok{/i} and 1.7 ms of added latency. It is also a "
  "concrete case of Section VI-B: under the plain mean (3) the six terms "
  "sum to 1.680 over a weight of 3.4, a score of 0.494, so this listed "
  "phishing domain would have been allowed; the decisive TI option is what "
  "blocked it.")

# --------------------------------------------------------------- VIII
H1("VIII", "How the Proxy Was Evaluated")
P("All code, data, models and evaluation scripts used for this paper "
  "are at commit 145852e of the project repository. Correctness comes "
  "from the project's pytest suite. Detection results "
  "come from harnesses that pass labelled domains through the production "
  "engine and aggregator classes, so every reported verdict is one the "
  "resolver would have produced; no scoring logic is re-implemented and no "
  "weight or threshold was tuned to the data. A FLAG or BLOCK verdict "
  "counts as positive and UNKNOWN as negative.")
H2("A", "The 720-Domain Synthetic Set")
P("The synthetic set has 720 generator-labelled rows: 240 benign (120 "
  "ordinary, 60 newly seen and 60 periodic) and 480 malicious (120 each "
  "of feed-listed, typosquat, DGA-like and beaconing); the newly seen and "
  "periodic benign rows are there to provoke false positives. Because the "
  "generator assigns the labels, a module can agree with them by "
  "construction (the TI arm has precision 1.0 for this reason), so the set "
  "supports comparisons between configurations, not accuracy claims. We "
  "ran fourteen configurations "
  "(the five-module baseline, five single-module arms, five leave-one-out "
  "arms and three research arms that duplicate earlier ones), then a sweep "
  "of six paired thresholds and a one-at-a-time sweep of each weight from "
  "0.25 to 2.0.")
H2("B", "The 1,000-Domain Real-World Set")
P("The real-world set was collected on 15 October 2026 with a fixed seed: "
  "500 malicious domains, 100 from each of the five live feeds, and 500 "
  "benign domains from Tranco list N26XW [@tranco], 250 from ranks 1 to "
  "10,000 and 250 from ranks 10,001 to 100,000. An RDAP lookup was made "
  "and its answer frozen for every registrable domain, so the evaluation "
  "replays offline; 577 of the 794 lookups returned a registration date, "
  "and a domain without one is left out of the RDAP score. The labels are feed "
  "listings and popularity ranks, not verified ground truth. TI is "
  "disabled in every arm, since the malicious rows came from the feeds; "
  "it is measured only as its false-positive rate on the Tranco domains. "
  "NRD and beaconing are not evaluated, because a list of names has no "
  "query history. Shipped defaults, with ten typosquat brands, are used "
  "throughout.")
H2("C", "Timing Method")
P("Table VII was measured in reference mode on 7 September 2026 on one "
  "machine (Linux x86_64, Python 3.12.3), with the code of the project's "
  "first release (commit a52ae7b), and repeated on the final code "
  "(Section IX-G). Mode A calls each module's evaluation directly to "
  "isolate its cost; Mode B runs the full proxy against a loopback stub "
  "resolver, so network variance cannot hide the added latency. Mode A "
  "evaluated the "
  "720 synthetic names three times per configuration (2,160 calls, the "
  "first 20 discarded as warm-up); Mode B sent 300 queries per case and "
  "discarded the first 20.")

# --------------------------------------------------------------- IX
H1("IX", "Findings")
H2("A", "Test Suite and Classifier Checks")
P("The suite collects 1,071 tests; a full run on 26 October 2026 gave "
  "1,069 passed, 2 skipped and 0 failed. The DGA classifiers were "
  "evaluated on a separate synthetic set of 1,200 names (stratified 75/25 "
  "split, five-fold cross-validation). Model v1 reached accuracy 0.9400, "
  "precision 0.9286, recall 0.9533 and F1 0.9408 (cross-validated F1 "
  "0.9115 ± 0.015); v2 reached 0.9733, 0.9931, 0.9533 and 0.9728 "
  "(0.9707 ± 0.0043). This set is far easier than real traffic, so the "
  "figures only show that training and inference work end to end "
  "(Section IX-E).")
H2("B", "Removing and Isolating Modules (RQ1)")
TAB("IV", "Synthetic Ablation (720 Rows, Default Thresholds)",
    ["Configuration", "P", "R", "F1", "FPR"],
    [["All five modules", "1.000", "0.029", "0.057", "0.000"],
     ["TI only", "1.000", "0.250", "0.400", "0.000"],
     ["NRD only", "0.808", "0.525", "0.636", "0.250"],
     ["Typosquat only", "1.000", "0.248", "0.397", "0.000"],
     ["DGA only", "0.932", "0.288", "0.440", "0.042"],
     ["Beaconing only", "0.488", "0.250", "0.331", "0.525"],
     ["Without TI", "1.000", "0.485", "0.654", "0.000"],
     ["Without NRD", "1.000", "0.250", "0.400", "0.000"],
     ["Without typosquat", "1.000", "0.250", "0.400", "0.000"],
     ["Without DGA", "1.000", "0.250", "0.400", "0.000"],
     ["Without beaconing", "1.000", "0.029", "0.057", "0.000"]],
    [3.4, 1.3, 1.3, 1.3, 1.3],
    note="P = precision, R = recall, FPR = false-positive rate. TI "
         "precision is 1.0 by construction.", bold_rows=(0,))
P("Table IV gives the ablation. The full five-module configuration "
  "detected 14 of 480 malicious rows, a recall of 0.029, and every "
  "single-module and leave-one-out configuration except one did better. "
  "This is condition (4) at work, not a fault in any module. Beaconing "
  "could assess only 246 of the 720 rows, so for most rows the counted "
  "weight is 2.4. Synthetic typosquat and DGA rows are also newly seen, so "
  "NRD fires alongside the lexical module, but their agreement "
  "(0.4 + 0.5) gives only 0.9/2.4 ≈ 0.38, while TI adds a 0 that "
  "carries the largest weight. Removing TI lifts the same agreement to "
  "0.9/1.4 ≈ 0.64 and recall to 0.485. Removing NRD lets TI meet (4) "
  "exactly (1.0 against 1.0), so all 120 listed rows are flagged. Removing "
  "beaconing changes nothing, because the beaconing rows were caught only "
  "by beaconing alone. The weight sweep confirmed that no single weight "
  "change recovers recall: the best F1 (0.670) came from NRD at weight "
  "1.5, with recall 0.506 at precision 0.992, and raising NRD to 2.0 "
  "lifted recall only to 0.517 while the false-positive rate jumped to "
  "0.25.")
FIGW("fig5_results_panels.png", 17.0, 4,
     "Results charts. (a) Precision, recall and F1 on the synthetic set as "
     "both thresholds are lowered with the weights unchanged; the default "
     "pair is circled, and at 0.70/0.90 nothing is predicted positive, so "
     "precision is reported as 0. (b) Share of real-world domains scored at "
     "least 0.5 by DGA v1 and v2, by label count: v1 fires on every name "
     "with three or more labels, whatever its class.")
H2("C", "Moving the Flag and Block Thresholds")
P("Fig. 4(a) lowers both thresholds together with the weights unchanged. At "
  "0.30/0.50 precision stays at 1.000 while recall rises to 0.740 "
  "(F1 0.850); at 0.20/0.40 recall reaches 0.796 and precision falls to "
  "0.960. Recall can therefore be recovered without retraining. We do not "
  "adopt the lower thresholds, because choosing them on one "
  "generator-labelled set would fit the generator; a threshold has to be "
  "chosen against false positives measured on real traffic.")
H2("D", "Feed-Listed Versus Tranco Domains (RQ1, RQ2)")
P("Table V gives the real-world results with reference name handling and "
  "DGA v1. TI flagged none of the 500 Tranco domains (false-positive rate "
  "0/500). The dilution finding transfers: registration age alone reached "
  "a recall of 0.232, but DGA, typosquat and RDAP combined reached only "
  "0.106, for the reason given by (4).")
TAB("V", "Real-World Evaluation, TI Off (500 Malicious, 500 Benign)",
    ["Configuration", "P", "R", "F1", "FPR"],
    [["DGA v1 only", "0.799", "0.708", "0.751", "0.178"],
     ["Typosquat only", "0.800", "0.008", "0.016", "0.002"],
     ["RDAP only", "0.943", "0.232", "0.372", "0.014"],
     ["DGA + typosquat", "0.929", "0.052", "0.099", "0.004"],
     ["DGA + typosquat + RDAP", "0.964", "0.106", "0.191", "0.004"]],
    [3.4, 1.3, 1.3, 1.3, 1.3],
    note="Labels are feed listings and Tranco ranks. The DGA v1 recall is "
         "an artefact (Section IX-E).")
P("Registration age was the most precise heuristic. Of the malicious "
  "domains RDAP could date, 29.4% (116 of 395) scored at least 0.5, "
  "against 2.0% (7 of 347) of benign ones, giving precision 0.943 at a "
  "false-positive rate of 0.014. Ages were measured after listing, so "
  "these domains were younger still when first seen, and the figure is if "
  "anything conservative. Typosquatting fired on only 4 of the 500 "
  "malicious domains: real phishing mostly impersonates brands outside "
  "any fixed list of ten.")
H2("E", "Why the First DGA Model Looked Strong")
P("Read alone, Table V makes DGA v1 the best real-world detector; it is "
  "not. The largest coefficient of v1 belongs to the label count (2.68), and Fig. 4(b) "
  "shows the consequence: v1 scored at least 0.5 on every name with three "
  "or more labels, malicious (324 of 324) or benign (51 of 51), so that "
  "{i}google.com{/i} scored 0.002 and {i}a.b.google.com{/i} 0.9999. On "
  "two-label names it fired on 17.1% of malicious and 8.5% of benign "
  "domains, a weak signal. The cause lay in the training data. Its suffix "
  "list contained {i}co.uk{/i}, so all 157 three-label training rows ended "
  "in {i}co.uk{/i}, the label analysed for them was {i}co{/i} in both "
  "classes, and the label count was the only feature that separated "
  "them.")
TAB("VI", "DGA Model v1 Versus v2",
    ["Criterion", "v1", "v2"],
    [["Score independent of depth", "no", "yes"],
     ["Synthetic held-out F1", "0.9408", "0.9728"],
     ["Benign FPR, 3+ vs 2 labels", "100% / 8.5%", "9.8% / 7.1%"],
     ["Benign FPR, DGA only", "0.178", "0.074"],
     ["Phishing recall, DGA only", "0.708", "0.250"],
     ["All heuristics: P / R", "0.964 / 0.106", "0.973 / 0.072"]],
    [4.0, 2.3, 2.3])
P("Model v2 changes only the features, removing the label count and "
  "locating the label with the PSL; dataset, seed, split and model family "
  "are unchanged, and the acceptance criteria were fixed before training. "
  "Retraining v1 with the current library reproduced its published "
  "metrics, so the difference comes from the features alone (Table VI). "
  "The v2 score no longer depends on subdomain depth, and its benign "
  "false-positive rate fell from 0.178 to 0.074. Its phishing recall fell "
  "to 0.250, a more realistic figure but still not a DGA metric, since "
  "phishing domains are rarely generated by algorithm.")
H2("F", "Phishing Hosted on Shared Platforms")
P("Of the 500 malicious domains, 213 (42.6%) were subdomains of shared "
  "platforms such as {i}pages.dev{/i}, {i}web.app{/i} and "
  "{i}netlify.app{/i}, and the combined heuristics caught only 3 of them: "
  "registration age sees the platform's old registration, and the "
  "attacker chooses the label freely. Re-running the evaluation with full "
  "PSL handling left RDAP's detections almost unchanged (recall 0.238, "
  "precision 0.944) but moved 170 malicious and 4 benign platform-hosted "
  "rows from a false “assessed, clean” to “cannot assess”. "
  "Among the domains RDAP could genuinely judge, it then fired on 52.0% "
  "of malicious against 2.0% of benign domains. Typosquat kept its four "
  "detections and lost its one false positive ({i}google.com.ph{/i}), and "
  "the combined heuristics reached precision 0.984 at recall 0.120. For "
  "this class, coverage has to come from feeds, which is why live mode "
  "consults several.")
H2("G", "Cost per Query (RQ3)")
P("Table VII gives the end-to-end added latency in Mode B for two runs: "
  "the first release on the Linux host (commit a52ae7b) and the final code "
  "on a Windows 11 laptop with Python 3.13.5 (commit 145852e). With all "
  "five modules, filtering added a median of 1.09 ms in the first run and "
  "1.20 ms in the second; the 99th percentile rose from 4.11 to 11.9 ms, a "
  "longer tail on the laptop. For the final run we added a counter to the "
  "stub resolver itself: it received none of the 300 blocked queries and "
  "all 300 in every forwarded case, which confirms the enforcement result "
  "independently of the proxy's own records. The final code also records a "
  "blocked query's latency before writing its log line; the first release "
  "counted that write, which costs little on Linux but several "
  "milliseconds on the laptop.")
P("In Mode A on the first run, the mean cost of one evaluation was "
  "0.0027 ms for NRD, 0.0028 ms for TI, 0.0178 ms for beaconing, "
  "0.0256 ms for DGA and 0.0518 ms for typosquat, which compares the name "
  "with every brand and costs about 18 times as much as the indexed TI "
  "lookup (about 15 times in the final run). Dispatching all five took a "
  "median of 0.143 ms (99th percentile 0.251 ms) over an engine floor of "
  "0.001 ms. The ranking of modules and cases is the same in both runs. "
  "RDAP, which adds only a cache read to the query path, was not part of "
  "either measurement.")
TAB("VII", "End-to-End Added Latency, Mode B (ms, p50 / p99)",
    ["Case", "First release (Linux)", "Final code (Windows)",
     "Upstream"],
    [["Forwarded, no modules", "0.034 / 1.512", "0.260 / 0.557", "300 / 300"],
     ["Forwarded, 5 modules", "1.090 / 4.108", "1.202 / 11.855", "300 / 300"],
     ["Blocked (enforced)", "0.278 / 7.573", "0.560 / 2.583", "0 / 0"],
     ["Forwarded, module down", "0.191 / 2.386", "0.650 / 1.279", "300 / 300"]],
    [2.9, 2.05, 2.05, 1.6],
    note="300 queries per case. Upstream: queries forwarded according to the "
         "proxy's records / queries received at the stub resolver (final run; "
         "the first run recorded the same proxy counts).")
H2("H", "Max and Noisy-OR on the Same Evidence")
P("To test whether the mean is simply the wrong rule, we re-combined the "
  "same module outputs with two common alternatives: the maximum score, and "
  "noisy-OR, 1 − Π(1 − {i}s{/i}{sub}i{/sub}). Each uses only modules with "
  "status {i}ok{/i} and the shipped flag threshold of 0.5; the weighted-mean "
  "column reproduces Tables IV and VI exactly, so every difference in "
  "Table VIII comes from the rule alone. Both alternatives recover recall: "
  "on real domains with DGA v2, from 0.072 to 0.412 (max) and 0.416 "
  "(noisy-OR). The cost is the opposite failure. A single noisy module now "
  "decides, so the false-positive rate on Tranco domains rises from 0.002 "
  "to 0.088, or 44 of 500 popular sites. On the synthetic set, max flags "
  "189 of 240 benign rows: beaconing fires on 126 of the 180 ordinary and "
  "periodic rows, and NRD on all 60 newly seen ones. With DGA v1 the max rule "
  "reached recall 0.838, but only by passing the label-count artefact "
  "straight through (false-positive rate 0.190). Neither rule is a free "
  "fix: the mean hides a true signal, and max exposes every false one.", True)
TAB("VIII", "Combination Rules on the Same Module Outputs",
    ["Rule", "Synthetic P / R / FPR", "Real (v2) P / R / FPR"],
    [["Weighted mean", "1.000 / 0.029 / 0.000", "0.973 / 0.072 / 0.002"],
     ["Max", "0.718 / 1.000 / 0.787", "0.824 / 0.412 / 0.088"],
     ["Noisy-OR", "0.718 / 1.000 / 0.787", "0.822 / 0.416 / 0.090"]],
    [1.9, 3.35, 3.35],
    note="Flag threshold 0.5. Real-world arm: TI off, DGA + typosquat + "
         "RDAP. Synthetic arm: all five modules.")
# --------------------------------------------------------------- X
H1("X", "What These Results Do Not Show")
ENUM("1", "{i}Labels.{/i} Labels come from a generator, feed listings and "
     "popularity ranks, so no figure here is an accuracy on live traffic.")
ENUM("2", "{i}Default configuration.{/i} Under (3) and (4) the shipped "
     "weights and thresholds under-detect on both datasets; decisive TI "
     "helps listed domains only.")
ENUM("3", "{i}Coverage.{/i} NRD and beaconing were evaluated only "
     "synthetically, DGA recall has not been measured on a real DGA corpus, "
     "and platform-hosted names stay out of reach (Section IX-F).")
ENUM("4", "{i}Transport.{/i} Clients using DNS over HTTPS [@rfc8484] or "
     "TLS [@rfc7858] bypass enforcement, and identifier randomisation does "
     "not stop an on-path attacker.")
ENUM("5", "{i}Deployment.{/i} Each latency run used a single machine, "
     "and neither measured RDAP or queries over TCP. The console has no "
     "rate limiting or account lockout, so it suits local use only.")

# --------------------------------------------------------------- XI
H1("XI", "Conclusion and Next Steps")
P("The proxy puts six detection signals behind one module interface and a "
  "transparent weighted mean, records the evidence for every decision, and "
  "keeps deciding separate from enforcing. Its main result is a measured "
  "design trade-off rather than an accuracy figure. Because a weighted "
  "mean divides a confident signal "
  "by the weight of every module that found nothing, a single signal can "
  "raise a flag only if it outweighs all the others combined; this "
  "suppressed recall on the synthetic benchmark (0.029) and again on real "
  "domains (0.106 against 0.232 for registration age alone). Registration "
  "age proved the most precise heuristic, and a strong-looking DGA result "
  "proved to be a one-feature artefact. Replacing the mean with max or "
  "noisy-OR recovers recall but lets every module's false alarms through, "
  "so the rule has to be chosen together with per-module false-positive "
  "control rather than in isolation.")
P("Future work follows directly: calibrating each module's score so that "
  "a confident signal can stand without admitting its false alarms, "
  "evaluated on labelled live traffic; DGA recall on a real DGA corpus; "
  "NRD and beaconing on recorded query logs; and enforcement for encrypted "
  "DNS.")


# ==========================================================================
# citation numbering (first appearance, in document order)
# ==========================================================================
CITE_RE = re.compile(r"\[@([a-z0-9]+)\]")
ORDER = []


def _scan(text):
    for k in CITE_RE.findall(text):
        if k not in REFS:
            raise KeyError(f"unknown citation key {k}")
        if k not in ORDER:
            ORDER.append(k)


for blk in B:
    for part in blk[1:]:
        if isinstance(part, str):
            _scan(part)
        elif isinstance(part, list):
            for row in part:
                for cell in (row if isinstance(row, list) else [row]):
                    _scan(str(cell))
unused = set(REFS) - set(ORDER)
if unused:
    raise SystemExit(f"references never cited: {sorted(unused)}")
NUM = {k: i + 1 for i, k in enumerate(ORDER)}


def resolve(text):
    return CITE_RE.sub(lambda m: f"[{NUM[m.group(1)]}]", text)


# ==========================================================================
# rendering helpers
# ==========================================================================
def set_cols(section, num):
    sectPr = section._sectPr
    cols = sectPr.find(qn("w:cols"))
    if cols is None:
        cols = OxmlElement("w:cols")
        sectPr.append(cols)
    for ch in list(cols):
        cols.remove(ch)
    cols.set(qn("w:num"), str(num))
    cols.set(qn("w:space"), str(int(COL_GAP / 2.54 * 1440)))


def geometry(sec):
    sec.page_width, sec.page_height = Cm(PAGE_W), Cm(PAGE_H)
    sec.left_margin = sec.right_margin = Cm(M_SIDE)
    sec.top_margin, sec.bottom_margin = Cm(M_TOP), Cm(M_BOTTOM)
    sec.header_distance = Cm(1.27)
    sec.footer_distance = Cm(1.27)


def new_section(doc, cols):
    sec = doc.add_section(WD_SECTION.CONTINUOUS)
    geometry(sec)
    set_cols(sec, cols)
    return sec


def font(run, size=10, bold=False, italic=False, sub=False, sup=False,
         smallcaps=False):
    run.font.name = "Times New Roman"
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    run.font.subscript = sub
    run.font.superscript = sup
    if smallcaps:
        run.font.small_caps = True
    rpr = run._element.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts")
        rpr.append(rf)
    for a in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
        rf.set(qn(a), "Times New Roman")


def smart(text):
    """Typographic quotes: "x" -> “x”, apostrophes -> ’."""
    out, open_q = [], True
    for ch in text:
        if ch == '"':
            out.append("“" if open_q else "”")
            open_q = not open_q
        elif ch == "'":
            out.append("’")
        else:
            out.append(ch)
    return "".join(out)


TAG_RE = re.compile(r"(\{/?(?:i|b|sub|sup)\})")


def rich(p, text, size=10, bold=False, italic=False):
    """Add text with {i}{b}{sub}{sup} markup to paragraph p."""
    state = {"i": italic, "b": bold, "sub": False, "sup": False}
    for tok in TAG_RE.split(smart(resolve(text))):
        if not tok:
            continue
        m = re.fullmatch(r"\{(/?)(i|b|sub|sup)\}", tok)
        if m:
            state[m.group(2)] = (m.group(1) == "")
            continue
        r = p.add_run(tok)
        font(r, size=size, bold=state["b"], italic=state["i"],
             sub=state["sub"], sup=state["sup"])


def para(doc, align=J, first=0.0, before=0, after=0, left=0.0,
         keep_next=False):
    p = doc.add_paragraph()
    f = p.paragraph_format
    f.alignment = align
    f.first_line_indent = Cm(first) if first else None
    f.left_indent = Cm(left) if left else None
    f.space_before, f.space_after = Pt(before), Pt(after)
    f.line_spacing = 1.0
    f.widow_control = True
    if keep_next:
        f.keep_with_next = True
    return p


TBLPR_ORDER = ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual",
               "tblStyleRowBandSize", "tblStyleColBandSize", "tblW", "jc",
               "tblCellSpacing", "tblInd", "tblBorders", "shd", "tblLayout",
               "tblCellMar", "tblLook"]


def tblpr_insert(tblPr, el):
    """Insert a tblPr child at its schema position (Word rejects misorder)."""
    name = el.tag.split("}")[1]
    later = TBLPR_ORDER[TBLPR_ORDER.index(name) + 1:]
    for child in tblPr:
        if child.tag.split("}")[1] in later:
            child.addprevious(el)
            return
    tblPr.append(el)


def borders(table, val="single", sz=4, edges=("top", "left", "bottom",
            "right", "insideH", "insideV")):
    tblPr = table._tbl.tblPr
    b = OxmlElement("w:tblBorders")
    for e in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{e}")
        if e in edges:
            el.set(qn("w:val"), val)
            el.set(qn("w:sz"), str(sz))
            el.set(qn("w:space"), "0")
            el.set(qn("w:color"), "000000")
        else:
            el.set(qn("w:val"), "nil")
        b.append(el)
    tblpr_insert(tblPr, b)


def fix_grid(table, widths_cm):
    """Make the table grid agree with the cell widths, and fix the layout.

    python-docx writes an equal-width grid across the full page. Word draws
    from the cell widths, but LibreOffice, Google Docs and most converters
    draw from the grid, so the table came out page-wide there, overflowing
    the column and hiding the label column. A matching grid, a fixed total
    width and a fixed layout make every renderer draw the same table.
    """
    twips = [int(round(w / 2.54 * 1440)) for w in widths_cm]
    tbl = table._tbl
    grid = tbl.find(qn("w:tblGrid"))
    for col, w in zip(grid.findall(qn("w:gridCol")), twips):
        col.set(qn("w:w"), str(w))
    tblPr = tbl.tblPr
    tblW = tblPr.find(qn("w:tblW"))
    if tblW is None:
        tblW = OxmlElement("w:tblW")
        tblpr_insert(tblPr, tblW)
    tblW.set(qn("w:w"), str(sum(twips)))
    tblW.set(qn("w:type"), "dxa")
    layout = tblPr.find(qn("w:tblLayout"))
    if layout is None:
        layout = OxmlElement("w:tblLayout")
        tblpr_insert(tblPr, layout)
    layout.set(qn("w:type"), "fixed")


def cell_margins(table, cm=0.08):
    tblPr = table._tbl.tblPr
    mar = OxmlElement("w:tblCellMar")
    for side in ("left", "right"):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:w"), str(int(cm / 2.54 * 1440)))
        el.set(qn("w:type"), "dxa")
        mar.append(el)
    tblpr_insert(tblPr, mar)


def keep_table_together(table):
    for row in table.rows:
        trPr = row._tr.get_or_add_trPr()
        cs = OxmlElement("w:cantSplit")
        trPr.append(cs)
        for c in row.cells:
            for p in c.paragraphs:
                p.paragraph_format.keep_with_next = True


# ==========================================================================
# render
# ==========================================================================
doc = Document()
st = doc.styles["Normal"]
st.font.name = "Times New Roman"
st.font.size = Pt(10)
st.paragraph_format.space_after = Pt(0)
sec0 = doc.sections[0]
geometry(sec0)
set_cols(sec0, 1)

# title
p = para(doc, align=C, after=6)
r = p.add_run(TITLE)
font(r, size=24)

# authors, in the layout of the team's v10: one line of names with
# affiliation marks, the affiliations, then the e-mail list
p = para(doc, align=C, after=2)
for i, (name, email, aff) in enumerate(AUTHORS):
    r = p.add_run(name)
    font(r, size=11, bold=True)
    r = p.add_run(str(aff))
    font(r, size=11, bold=True, sup=True)
    if i < len(AUTHORS) - 1:
        font(p.add_run(", "), size=11, bold=True)
for mark, text in AFFILIATIONS:
    p = para(doc, align=C, after=0)
    font(p.add_run(str(mark)), size=10, sup=True)
    font(p.add_run(" " + text), size=10)
p = para(doc, align=C, before=4, after=0)
font(p.add_run("Emails:"), size=10, bold=True)
for name, email, _ in AUTHORS:
    p = para(doc, align=C, after=0)
    font(p.add_run(f"{name}: {email}"), size=10)
para(doc, after=6)

# body in two columns, starting with abstract
new_section(doc, 2)
p = para(doc, after=6)
rich(p, "{i}Abstract{/i}—", size=9, bold=True)
rich(p, ABSTRACT, size=9, bold=True)
p = para(doc, after=8)
rich(p, "{i}Keywords—" + KEYWORDS + "{/i}", size=9, bold=True)

fig_widths = {}
for blk in B:
    kind = blk[0]
    if kind == "h1":
        _, n, t = blk
        p = para(doc, align=C, before=8, after=4, keep_next=True)
        r = p.add_run(f"{n}. ")
        font(r, size=10, smallcaps=True)
        r = p.add_run(t)
        font(r, size=10, smallcaps=True)
    elif kind == "h2":
        _, n, t = blk
        p = para(doc, align=L, before=5, after=3, keep_next=True)
        rich(p, "{i}" + f"{n}. {t}" + "{/i}")
    elif kind == "p":
        _, t, ind = blk
        p = para(doc, first=0.36 if ind else 0.0)
        rich(p, t)
    elif kind == "bullet":
        p = para(doc, left=0.5, first=-0.3)
        rich(p, "•\t" + blk[1])
        p.paragraph_format.tab_stops.add_tab_stop(Cm(0.5))
    elif kind == "enum":
        _, n, t = blk
        p = para(doc, left=0.5, first=-0.5, after=1)
        p.paragraph_format.tab_stops.add_tab_stop(Cm(0.5))
        rich(p, f"{n})\t" + t)
    elif kind == "eq":
        _, t, n = blk
        p = para(doc, align=L, before=4, after=4)
        ts = p.paragraph_format.tab_stops
        ts.add_tab_stop(Cm(COL_W / 2), WD_TAB_ALIGNMENT.CENTER)
        ts.add_tab_stop(Cm(COL_W - 0.02), WD_TAB_ALIGNMENT.RIGHT)
        rich(p, "\t" + t + f"\t({n})")
    elif kind == "figwide":
        # Floating, borderless one-cell table pinned to the top of the page
        # and spanning both columns, as in the IEEE template; the columns
        # flow around it, so no section break and no forced page gap.
        _, path, w, n, cap = blk
        full = PAGE_W - 2 * M_SIDE
        t = doc.add_table(rows=1, cols=1)
        t.autofit = False
        borders(t, val="nil")
        tblPr = t._tbl.tblPr
        fp = OxmlElement("w:tblpPr")
        for k, v in (("leftFromText", "0"), ("rightFromText", "0"),
                     ("topFromText", "0"), ("bottomFromText", "227"),
                     ("vertAnchor", "margin"), ("horzAnchor", "margin"),
                     ("tblpXSpec", "center"), ("tblpYSpec", "top")):
            fp.set(qn(f"w:{k}"), v)
        tblPr.insert(0, fp) if tblPr.find(qn("w:tblStyle")) is None \
            else tblPr.find(qn("w:tblStyle")).addnext(fp)
        ov = OxmlElement("w:tblOverlap")
        ov.set(qn("w:val"), "never")
        tblpr_insert(tblPr, ov)
        cell = t.rows[0].cells[0]
        cell.width = Cm(full)
        q = cell.paragraphs[0]
        q.paragraph_format.alignment = C
        q.paragraph_format.space_after = Pt(0)
        q.add_run().add_picture(os.path.join(FIG, path), width=Cm(w))
        q = cell.add_paragraph()
        q.paragraph_format.alignment = J
        q.paragraph_format.space_before = Pt(3)
        q.paragraph_format.space_after = Pt(0)
        rich(q, f"Fig. {n}.  ", size=8)
        rich(q, cap, size=8)
    elif kind == "fig1col":
        _, path, w, n, cap = blk
        p = para(doc, align=C, before=6, keep_next=True)
        p.add_run().add_picture(os.path.join(FIG, path), width=Cm(w))
        p = para(doc, align=J, before=3, after=8)
        rich(p, f"Fig. {n}.  ", size=8)
        rich(p, cap, size=8)
    elif kind == "table":
        _, n, cap, headers, rows, widths, note, bold_rows, body_size = blk
        p = para(doc, align=C, before=6, keep_next=True)
        r = p.add_run(f"TABLE {n}")
        font(r, size=8)
        p = para(doc, align=C, after=3, keep_next=True)
        r = p.add_run(cap.upper())
        font(r, size=8, smallcaps=False)
        t = doc.add_table(rows=1, cols=len(headers))
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        t.autofit = False
        borders(t, sz=4)
        cell_margins(t)
        for i, h in enumerate(headers):
            c = t.rows[0].cells[i]
            c.width = Cm(widths[i])
            q = c.paragraphs[0]
            q.paragraph_format.alignment = C if i else L
            rich(q, h, size=body_size, bold=True)
        for ri, row in enumerate(rows):
            cells = t.add_row().cells
            for i, v in enumerate(row):
                cells[i].width = Cm(widths[i])
                q = cells[i].paragraphs[0]
                q.paragraph_format.alignment = C if i else L
                rich(q, str(v), size=body_size, bold=(ri in bold_rows))
        keep_table_together(t)
        fix_grid(t, widths)
        if note:
            p = para(doc, align=J, before=2, after=6)
            rich(p, note, size=7.5)
        else:
            para(doc, after=4)

# acknowledgment, including the disclosure of AI assistance that IEEE
# policy requires (system used, and which parts it was used for)
p = para(doc, align=C, before=8, after=4, keep_next=True)
r = p.add_run("Acknowledgment")
font(r, size=10, smallcaps=True)
p = para(doc, first=0.36)
rich(p, ACKNOWLEDGMENT)

# references
p = para(doc, align=C, before=8, after=4, keep_next=True)
r = p.add_run("References")
font(r, size=10, smallcaps=True)
for k in ORDER:
    p = para(doc, align=J, left=0.62, first=-0.62, after=1)
    p.paragraph_format.tab_stops.add_tab_stop(Cm(0.62))
    rich(p, f"[{NUM[k]}]\t" + REFS[k], size=8)

# continuous break at the end balances the columns of the last page
new_section(doc, 2)

doc.core_properties.title = TITLE
doc.core_properties.author = ", ".join(name for name, _, _ in AUTHORS)

doc.save(OUT)
print("saved", OUT)
print("references:", len(ORDER))
for k in ORDER:
    print(f"  [{NUM[k]}] {k}")
