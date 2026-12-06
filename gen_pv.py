"""Generate ProVerif models for CBKE Classic, Option 1 (hybrid ML-KEM), Option 2 (hybrid + KEM-auth).
Scenarios:
  base  : Dolev-Yao attacker; MA, key confidentiality, identity concealment
  fs    : phase 1 reveals all long-term keys (skI/skR, dk_I/dk_R) -> secrecy of past LK_IR
  hndl  : phase 1 reveals ALL ECC secrets (static, CA, ephemeral x,y) = harvest-now-decrypt-later with CRQC
  qauth : ECC broken from the start (static + CA keys public) -> mutual authentication under quantum attacker
"""
import sys, os

HEADER = r"""
free c: channel.
type G. type exponent. type key. type skem. type coins. type cakey.

const g: G [data].
fun exp(G, exponent): G.
equation forall x:exponent, y:exponent; exp(exp(g,x),y) = exp(exp(g,y),x).

const suite, two, three: bitstring.

(* ECQV implicit certificate (abstraction): binds identity to EC public key *)
fun capk(cakey): bitstring.
fun mkcert(bitstring, G, cakey): bitstring.
reduc forall id:bitstring, P:G, k:cakey; certid(mkcert(id,P,k)) = id.
reduc forall id:bitstring, P:G, k:cakey; recon(mkcert(id,P,k), capk(k)) = P.

(* hash, KDF, MAC, symmetric encryption *)
fun h(bitstring): bitstring.
fun kdfM(bitstring): key.
fun kdfL(bitstring): key.
fun mac(key, bitstring): bitstring.
fun senc(bitstring, key): bitstring.
reduc forall m:bitstring, k:key; sdec(senc(m,k),k) = m.

(* ML-KEM *)
fun kempk(skem): bitstring.
fun kemct(bitstring, coins): bitstring.
fun kemss(bitstring, coins): bitstring.
reduc forall sk:skem, r:coins; decap(sk, kemct(kempk(sk), r)) = kemss(kempk(sk), r).

free idA, idB: bitstring [private].
free idE: bitstring.
free secI, secR: bitstring [private].
(* Pre-provisioned, CA (ML-DSA) authenticated Cert^PQ store: binds identity -> ML-KEM key *)
fun pqdk(bitstring): skem [private].

event sentI(bitstring, bitstring, key).
event sentR(bitstring, bitstring, key).
event acceptI(bitstring, bitstring, key).
event acceptR(bitstring, bitstring, key).
"""

QUERIES_BASE = r"""
query a:bitstring, b:bitstring, k:key; inj-event(acceptI(a,b,k)) ==> inj-event(sentR(a,b,k)).
query a:bitstring, b:bitstring, k:key; inj-event(acceptR(a,b,k)) ==> inj-event(sentI(a,b,k)).
query attacker(secI).
query attacker(secR).
query attacker(idA).
"""
QUERIES_SEC = r"""
query attacker(secI).
query attacker(secR).
"""
QUERIES_KEYS = r"""
query secret LKI. query secret MKI. query secret LKR. query secret MKR.
"""
QUERIES_AI = r"""
query a:bitstring, b:bitstring, k:key; inj-event(acceptI(a,b,k)) ==> inj-event(sentR(a,b,k)).
"""
QUERIES_AR = r"""
query a:bitstring, b:bitstring, k:key; inj-event(acceptR(a,b,k)) ==> inj-event(sentI(a,b,k)).
"""
QUERIES_AUTH = r"""
query a:bitstring, b:bitstring, k:key; inj-event(acceptI(a,b,k)) ==> inj-event(sentR(a,b,k)).
query a:bitstring, b:bitstring, k:key; inj-event(acceptR(a,b,k)) ==> inj-event(sentI(a,b,k)).
"""


def procs(variant, scen):
    rev_eph_I = "phase 1; out(c, x)" if scen in ("hndl", "hndlkeys") else "0"
    rev_eph_R = "phase 1; out(c, y)" if scen in ("hndl", "hndlkeys") else "0"
    if scen in ("kciI", "qkciI"):      # A (initiator) compromised: only B counts as honest peer of I
        hon = lambda v: f"({v} = idB)"
    elif scen in ("kciR", "qkciR"):    # B (responder) compromised: only A counts as honest peer of R
        hon = lambda v: f"({v} = idA)"
    else:
        hon = lambda v: f"({v} = idA || {v} = idB)"

    if variant == "classic":
        initp = f"""
let Init(idI:bitstring, skI:exponent, certI:bitstring, ekI:bitstring, dkI:skem, pkCA:bitstring) =
  new x:exponent; new skK:skem; new rR:coins;
  out(c, (suite, certI));                                   (* M1 *)
  in(c, (=suite, certR:bitstring));                         (* M2 *)
  let idR = certid(certR) in
  let PKR = recon(certR, pkCA) in
  let X = exp(g,x) in
  out(c, X);                                                (* M3 *)
  in(c, Y:G);                                               (* M4 *)
  let Z = h((exp(Y,x), exp(PKR,x), exp(Y,skI))) in
  let MacK = kdfM(Z) in let LK = kdfL(Z) in
  event sentI(idI, idR, LK);
  out(c, mac(MacK, (two, idI, idR, X, Y)));                 (* M5 *)
  in(c, macR:bitstring);                                    (* M6 *)
  if macR = mac(MacK, (three, idR, idI, Y, X)) then
  if {hon('idR')} then
  let LKI = LK in let MKI = MacK in
  event acceptI(idI, idR, LK);
  out(c, senc(secI, LK)); {rev_eph_I}.
"""
        respp = f"""
let Resp(idR:bitstring, skR:exponent, certR:bitstring, ekR:bitstring, dkR:skem, pkCA:bitstring) =
  new y:exponent; new r:coins; new rI:coins;
  in(c, (=suite, certI:bitstring));
  let idI = certid(certI) in
  let PKI = recon(certI, pkCA) in
  out(c, (suite, certR));
  in(c, X:G);
  let Y = exp(g,y) in
  out(c, Y);
  let Z = h((exp(X,y), exp(X,skR), exp(PKI,y))) in
  let MacK = kdfM(Z) in let LK = kdfL(Z) in
  in(c, macI:bitstring);
  if macI = mac(MacK, (two, idI, idR, X, Y)) then
  event sentR(idI, idR, LK);
  out(c, mac(MacK, (three, idR, idI, Y, X)));
  if {hon('idI')} then
  let LKR = LK in let MKR = MacK in
  event acceptR(idI, idR, LK);
  out(c, senc(secR, LK)); {rev_eph_R}.
"""
    elif variant == "opt1":
        initp = f"""
let Init(idI:bitstring, skI:exponent, certI:bitstring, ekI:bitstring, dkI:skem, pkCA:bitstring) =
  new x:exponent; new skK:skem; new rR:coins;
  out(c, (suite, certI));
  in(c, (=suite, certR:bitstring));
  let idR = certid(certR) in
  let PKR = recon(certR, pkCA) in
  let X = exp(g,x) in
  let PKK = kempk(skK) in
  out(c, (X, PKK));                                         (* M3: X, PK_KEM *)
  in(c, (Y:G, CK:bitstring));                               (* M4: Y, C_KEM  *)
  let kK = decap(skK, CK) in
  let TH = h((suite, certI, certR, X, PKK, Y, CK)) in
  let Z = h((exp(Y,x), exp(PKR,x), exp(Y,skI))) in
  let MacK = kdfM((Z, kK, TH)) in let LK = kdfL((Z, kK, TH)) in
  event sentI(idI, idR, LK);
  out(c, mac(MacK, (two, idI, idR, X, Y)));
  in(c, macR:bitstring);
  if macR = mac(MacK, (three, idR, idI, Y, X)) then
  if {hon('idR')} then
  let LKI = LK in let MKI = MacK in
  event acceptI(idI, idR, LK);
  out(c, senc(secI, LK)); {rev_eph_I}.
"""
        respp = f"""
let Resp(idR:bitstring, skR:exponent, certR:bitstring, ekR:bitstring, dkR:skem, pkCA:bitstring) =
  new y:exponent; new r:coins; new rI:coins;
  in(c, (=suite, certI:bitstring));
  let idI = certid(certI) in
  let PKI = recon(certI, pkCA) in
  out(c, (suite, certR));
  in(c, (X:G, PKK:bitstring));
  let Y = exp(g,y) in
  let CK = kemct(PKK, r) in let kK = kemss(PKK, r) in
  out(c, (Y, CK));
  let TH = h((suite, certI, certR, X, PKK, Y, CK)) in
  let Z = h((exp(X,y), exp(X,skR), exp(PKI,y))) in
  let MacK = kdfM((Z, kK, TH)) in let LK = kdfL((Z, kK, TH)) in
  in(c, macI:bitstring);
  if macI = mac(MacK, (two, idI, idR, X, Y)) then
  event sentR(idI, idR, LK);
  out(c, mac(MacK, (three, idR, idI, Y, X)));
  if {hon('idI')} then
  let LKR = LK in let MKR = MacK in
  event acceptR(idI, idR, LK);
  out(c, senc(secR, LK)); {rev_eph_R}.
"""
    else:  # opt2: hybrid + KEM-based implicit authentication (Cert^PQ pre-provisioned, referenced by hash)
        initp = f"""
let Init(idI:bitstring, skI:exponent, certI:bitstring, ekI:bitstring, dkI:skem, pkCA:bitstring) =
  new x:exponent; new skK:skem; new rR:coins;
  let refI = h((idI, ekI)) in
  out(c, (suite, certI, refI));                             (* M1: + ref_I *)
  in(c, (=suite, certR:bitstring, refR:bitstring));         (* M2: + ref_R *)
  let idR = certid(certR) in
  let PKR = recon(certR, pkCA) in
  let ekR = kempk(pqdk(idR)) in if refR = h((idR, ekR)) then  (* cache[ref_R] *)
  let X = exp(g,x) in
  let PKK = kempk(skK) in
  let CR = kemct(ekR, rR) in let kR = kemss(ekR, rR) in
  out(c, (X, PKK, CR));                                     (* M3: X, PK_KEM, C_R *)
  in(c, (Y:G, CK:bitstring, CI:bitstring));                 (* M4: Y, C_KEM, C_I  *)
  let kK = decap(skK, CK) in
  let kI = decap(dkI, CI) in
  let TH = h((suite, certI, refI, certR, refR, X, PKK, CR, Y, CK, CI)) in
  let Z = h((exp(Y,x), exp(PKR,x), exp(Y,skI))) in
  let MacK = kdfM((Z, kK, kR, kI, TH)) in let LK = kdfL((Z, kK, kR, kI, TH)) in
  event sentI(idI, idR, LK);
  out(c, mac(MacK, (two, idI, idR, X, Y)));
  in(c, macR:bitstring);
  if macR = mac(MacK, (three, idR, idI, Y, X)) then
  if {hon('idR')} then
  let LKI = LK in let MKI = MacK in
  event acceptI(idI, idR, LK);
  out(c, senc(secI, LK)); {rev_eph_I}.
"""
        respp = f"""
let Resp(idR:bitstring, skR:exponent, certR:bitstring, ekR:bitstring, dkR:skem, pkCA:bitstring) =
  new y:exponent; new r:coins; new rI:coins;
  let refR = h((idR, ekR)) in
  in(c, (=suite, certI:bitstring, refI:bitstring));
  let idI = certid(certI) in
  let PKI = recon(certI, pkCA) in
  let ekI = kempk(pqdk(idI)) in if refI = h((idI, ekI)) then  (* DB[ref_I] *)
  out(c, (suite, certR, refR));
  in(c, (X:G, PKK:bitstring, CR:bitstring));
  let kR = decap(dkR, CR) in
  let Y = exp(g,y) in
  let CK = kemct(PKK, r) in let kK = kemss(PKK, r) in
  let CI = kemct(ekI, rI) in let kI = kemss(ekI, rI) in
  out(c, (Y, CK, CI));
  let TH = h((suite, certI, refI, certR, refR, X, PKK, CR, Y, CK, CI)) in
  let Z = h((exp(X,y), exp(X,skR), exp(PKI,y))) in
  let MacK = kdfM((Z, kK, kR, kI, TH)) in let LK = kdfL((Z, kK, kR, kI, TH)) in
  in(c, macI:bitstring);
  if macI = mac(MacK, (two, idI, idR, X, Y)) then
  event sentR(idI, idR, LK);
  out(c, mac(MacK, (three, idR, idI, Y, X)));
  if {hon('idI')} then
  let LKR = LK in let MKR = MacK in
  event acceptR(idI, idR, LK);
  out(c, senc(secR, LK)); {rev_eph_R}.
"""

    pre_leak = {"qauth": "out(c, (skA, skB, skCA)) |", "kciI": "out(c, (skA, dkA)) |", "kciR": "out(c, (skB, dkB)) |",
                "qkciI": "out(c, (skA, skB, skCA, dkA)) |", "qkciR": "out(c, (skA, skB, skCA, dkB)) |"}.get(scen, "")
    if scen == "fs":
        post = "phase 1; out(c, (skA, skB, dkA, dkB))"
    elif scen in ("hndl", "hndlkeys"):
        post = "phase 1; out(c, (skA, skB, skCA))"
    else:
        post = "0"

    main = f"""
process
  new skCA:cakey; let pkCA = capk(skCA) in out(c, pkCA);
  new skA:exponent; new skB:exponent; let dkA = pqdk(idA) in let dkB = pqdk(idB) in
  let certA = mkcert(idA, exp(g,skA), skCA) in
  let certB = mkcert(idB, exp(g,skB), skCA) in
  let ekA = kempk(dkA) in let ekB = kempk(dkB) in
  out(c, (ekA, ekB));
  (
    {pre_leak}
    (* one compromised (dishonest) registered device E: all its secrets are public *)
    (new skE:exponent;
     out(c, (skE, pqdk(idE), mkcert(idE, exp(g,skE), skCA))))
  | (! Init(idA, skA, certA, ekA, dkA, pkCA))
  | (! Resp(idB, skB, certB, ekB, dkB, pkCA))
  | ({post})
  )
"""
    q = {"base": QUERIES_BASE, "fs": QUERIES_SEC, "hndl": QUERIES_SEC, "qauth": QUERIES_AUTH, "keys": QUERIES_KEYS,
         "hndlkeys": QUERIES_KEYS, "kciI": QUERIES_AI, "kciR": QUERIES_AR, "qkciI": QUERIES_AI, "qkciR": QUERIES_AR}[scen]
    return HEADER + q + initp + respp + main


if __name__ == "__main__":
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for v in ["classic", "opt1", "opt2"]:
        for s in ["base", "fs", "hndl", "qauth", "keys", "hndlkeys", "kciI", "kciR"] + (["qkciI", "qkciR"] if v == "opt2" else []):
            open(f"{out}/{v}_{s}.pv", "w").write(procs(v, s))
