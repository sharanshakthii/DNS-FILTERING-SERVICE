/* PRJ112 intro: The Digital Guardians — behaviour and rendering.

   Self-contained: it calls nothing in the login script and the login script
   calls nothing here. Any failure removes the intro and leaves the login
   page exactly as it was. All traffic shown is an illustration; nothing
   here queries or changes the real system.

   Rendering is a small hand-written WebGL renderer (no library): lines,
   glowing points and three cloaked guardians, all as lines and points. It is kept light on purpose:
   resolution and frame rate are capped, it pauses in a hidden tab, stops
   drawing once the title is up, and releases the GL context on exit.

   Every frame is a pure function of time t (seconds), so any moment can be
   reproduced exactly: ?intro=<ms> starts there, ?intro=<ms>&still holds it.

   Story (seconds):
     0.0  awakening   one particle; the camera approaches; the city wakes
     2.6  invasion    a red signal enters and corrupts connections
     5.4  guardians   three entrances: Network, Intelligence, Security
     9.6  assembly    low orbit; the ground lights; the three connect
    11.6  shield      the dome rises; red requests break on it, blue pass
    14.4  reveal      particles assemble into the console's logo
    16.6  end         title, tagline, the way in */
(function () {
  "use strict";
  var root = document.documentElement;
  var intro = document.getElementById("prj-intro");
  var form = document.querySelector("main.card");
  if (!intro) return;
  var reduced = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

  /* -- timeline ------------------------------------------------------------ */

  var S = { invade: 2.6, guard: 5.4, assemble: 9.6, shield: 11.6, reveal: 14.4, end: 16.6 };
  var ENTER = [5.6, 7.0, 8.4];
  var G = [[-8, 0, 4.6], [0, 0, -9.2], [8, 0, 4.6]];      // guardian positions
  // The guardians: original characters drawn in code — cloaked sentinels of
  // light, no faces. Each has its own colour and chest emblem.
  var GCOL = [[.5, .9, 1], [.74, .66, 1], [1, .8, .46]];   // network, intelligence, security
  var CORE = [0, 26, 0];
  var DOME_R = 115;

  /* -- elements ------------------------------------------------------------ */

  function $(s) { return intro.querySelector(s); }
  var el = {
    gl: $(".pi-gl"), fx: $(".pi-fx"), alert: $(".pi-alert"), corrupt: $(".pi-corrupt"),
    chapter: $(".pi-chapter"), roles: intro.querySelectorAll(".pi-role"), meter: $(".pi-meter"),
    seen: $(".pi-seen"), blocked: $(".pi-blocked"), passed: $(".pi-passed"), sub: $(".pi-sub"),
    qtag: $(".pi-qtag"), rail: intro.querySelectorAll(".pi-rail li"), railBox: $(".pi-rail"),
    card: $(".pi-card"), cardRows: intro.querySelectorAll(".pi-card li"), cardR: $(".pi-card-r"), cardV: $(".pi-card-v"),
    tags: intro.querySelectorAll(".pi-tags span"), log: $(".pi-log"), logList: $(".pi-log ol"),
    live: $(".pi-live"),
    end: $(".pi-end"), cta: $(".pi-cta"), sound: $("[data-sound]"), count: $(".pi-count"),
    logo: $(".pi-logo"), title: $("#pi-title")
  };

  /* -- small maths ----------------------------------------------------------- */

  function clamp(v, a, b) { return v < a ? a : v > b ? b : v; }
  function smooth(a, b, x) { x = clamp((x - a) / (b - a), 0, 1); return x * x * (3 - 2 * x); }
  function easeOut(x) { x = clamp(x, 0, 1); return 1 - Math.pow(1 - x, 3); }
  function easeIO(x) { x = clamp(x, 0, 1); return x < .5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2; }
  function rng(seed) {
    return function () {
      seed |= 0; seed = seed + 0x6D2B79F5 | 0;
      var t = Math.imul(seed ^ seed >>> 15, 1 | seed);
      t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
      return ((t ^ t >>> 14) >>> 0) / 4294967296;
    };
  }
  function sub3(a, b) { return [a[0] - b[0], a[1] - b[1], a[2] - b[2]]; }
  function norm(a) { var l = Math.hypot(a[0], a[1], a[2]) || 1; return [a[0] / l, a[1] / l, a[2] / l]; }
  function cross(a, b) { return [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]; }
  function dot(a, b) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }
  function perspective(fovy, asp, n, f) {
    var t = 1 / Math.tan(fovy / 2), nf = 1 / (n - f);
    return [t / asp, 0, 0, 0, 0, t, 0, 0, 0, 0, (f + n) * nf, -1, 0, 0, 2 * f * n * nf, 0];
  }
  function lookAt(e, c, up) {
    var z = norm(sub3(e, c)), x = norm(cross(up, z)), y = cross(z, x);
    return [x[0], y[0], z[0], 0, x[1], y[1], z[1], 0, x[2], y[2], z[2], 0, -dot(x, e), -dot(y, e), -dot(z, e), 1];
  }
  function mul(a, b) {
    var o = new Array(16);
    for (var c = 0; c < 4; c++) for (var r = 0; r < 4; r++) {
      o[c * 4 + r] = a[r] * b[c * 4] + a[4 + r] * b[c * 4 + 1] + a[8 + r] * b[c * 4 + 2] + a[12 + r] * b[c * 4 + 3];
    }
    return o;
  }

  /* -- quality: keep the laptop cool ------------------------------------------ */

  var small = Math.min(window.innerWidth, window.innerHeight) < 600;
  var weak = (navigator.hardwareConcurrency || 4) <= 4 || (navigator.deviceMemory || 8) <= 4 || small;
  var Q = { blocks: weak ? 11 : 15, dust: weak ? 500 : 1100, dpr: Math.min(window.devicePixelRatio || 1, weak ? 1 : 1.25), fps: 60, requests: weak ? 110 : 150 };

  /* -- the world ---------------------------------------------------------------- */

  var R = rng(112);
  var W = {};   // geometry, built once

  function build() {
    var grid = [], bld = [], arcs = [], plat = [], dome = [], nodes = [], dust = [];
    function seg(arr, p, q, col, ip, iq) {
      arr.push(p[0], p[1], p[2], col[0], col[1], col[2], col[3], ip[0], ip[1], ip[2], ip[3],
               q[0], q[1], q[2], col[0], col[1], col[2], col[3], iq[0], iq[1], iq[2], iq[3]);
    }
    function dxz(p) { return Math.hypot(p[0], p[2]); }
    var NEVER = 1e6;

    // ground grid
    for (var g = -114; g <= 114; g += 6) {
      var cg = [.10, .22, .48, g % 30 === 0 ? .30 : .13];
      seg(grid, [g, 0, -114], [g, 0, 114], cg, [NEVER, Math.abs(g), 0, 0], [NEVER, Math.hypot(g, 114), 0, 0]);
      seg(grid, [-114, 0, g], [114, 0, g], cg, [NEVER, Math.abs(g), 0, 0], [NEVER, Math.hypot(g, 114), 0, 0]);
    }

    // buildings: wireframe towers; a glowing node on each roof
    var B = Q.blocks, step = 12, half = (B - 1) / 2;
    for (var i = 0; i < B; i++) for (var j = 0; j < B; j++) {
      var x = (i - half) * step + (R() - .5) * 3, z = (j - half) * step + (R() - .5) * 3, dc = Math.hypot(x, z);
      if (dc < 19) continue;                                   // the plaza
      var w = 3 + R() * 4, d = 3 + R() * 4;
      var h = 5 + Math.pow(R(), 2.2) * 44 * (1.15 - dc / (B * step));
      var y0 = 0, x0 = x - w / 2, x1 = x + w / 2, z0 = z - d / 2, z1 = z + d / 2;
      var cb = [.16, .32, .68, .26], cr = [.36, .62, 1, .5], inf = [NEVER, dc, 0, 0];
      var c4 = [[x0, z0], [x1, z0], [x1, z1], [x0, z1]];
      for (var k = 0; k < 4; k++) {
        var a = c4[k], b = c4[(k + 1) % 4];
        seg(bld, [a[0], y0, a[1]], [b[0], y0, b[1]], cb, inf, inf);
        seg(bld, [a[0], h, a[1]], [b[0], h, b[1]], cr, inf, inf);
        seg(bld, [a[0], y0, a[1]], [a[0], h, a[1]], cb, inf, inf);
      }
      // a few floor lines so towers read as buildings, not boxes
      for (var f = 6; f < h - 2; f += 6) {
        for (var m = 0; m < 4; m++) {
          var p1 = c4[m], p2 = c4[(m + 1) % 4];
          seg(bld, [p1[0], f, p1[1]], [p2[0], f, p2[1]], [.14, .28, .6, .1], inf, inf);
        }
      }
      nodes.push({ p: [x, h + .6, z], dc: dc });
    }

    // the red signal enters here
    var entry = [-92, 20, -70];
    W.entry = entry;

    // connections: each node to its two nearest neighbours, arched
    var seen = {}, list = [];
    nodes.forEach(function (n, ia) {
      var near = nodes.map(function (o, ib) { return [ib, Math.hypot(o.p[0] - n.p[0], o.p[2] - n.p[2])]; })
                      .filter(function (e) { return e[0] !== ia; }).sort(function (u, v) { return u[1] - v[1]; }).slice(0, 2);
      near.forEach(function (e) {
        var key = Math.min(ia, e[0]) + "-" + Math.max(ia, e[0]);
        if (seen[key]) return; seen[key] = 1;
        list.push([n, nodes[e[0]], e[1]]);
      });
    });
    // a few long links into the plaza make the centre the network's heart
    for (var q = 0; q < 10; q++) list.push([nodes[(R() * nodes.length) | 0], { p: [0, 4, 0], dc: 0 }, 60]);
    W.arcs = [];
    list.forEach(function (L) {
      var A = L[0].p, Bp = L[1].p, mid = [(A[0] + Bp[0]) / 2, Math.max(A[1], Bp[1]) + L[2] * .35, (A[2] + Bp[2]) / 2];
      var dm = dxz(mid), w = R();
      var infect = R() < .7 ? S.invade + .5 + Math.hypot(mid[0] - entry[0], mid[2] - entry[2]) / 70 : NEVER;
      var N = 12, prev = A;
      for (var s = 1; s <= N; s++) {
        var u = s / N, v = 1 - u;
        var P = [v * v * A[0] + 2 * v * u * mid[0] + u * u * Bp[0], v * v * A[1] + 2 * v * u * mid[1] + u * u * Bp[1], v * v * A[2] + 2 * v * u * mid[2] + u * u * Bp[2]];
        seg(arcs, prev, P, [.3, .6, 1, .42], [infect, dm, (s - 1) / N, w], [infect, dm, u, w]);
        prev = P;
      }
      W.arcs.push({ A: A, M: mid, B: Bp, infect: infect, dm: dm, w: w });
    });
    nodes.forEach(function (n) {
      // a node is corrupted when the first of its links is
      n.infect = NEVER;
      W.arcs.forEach(function (a) { if ((a.A === n.p || a.B === n.p) && a.infect < n.infect) n.infect = a.infect; });
    });

    // central platform: rings and spokes that light during the assembly
    [3, 9.5, 12.5].forEach(function (r, ri) {
      for (var k = 0; k < 72; k++) {
        var a0 = k / 72 * Math.PI * 2, a1 = (k + 1) / 72 * Math.PI * 2;
        seg(plat, [Math.cos(a0) * r, .05, Math.sin(a0) * r], [Math.cos(a1) * r, .05, Math.sin(a1) * r],
            [.45, .8, 1, .55], [0, 0, ri * .08, 0], [0, 0, ri * .08, 0]);
      }
    });
    for (var sp = 0; sp < 40; sp++) {
      var an = sp / 40 * Math.PI * 2, ca = Math.cos(an), sa = Math.sin(an);
      for (var r0 = 12.5; r0 < 72; r0 += 4) {
        var r1 = r0 + 4;
        seg(plat, [ca * r0, .05, sa * r0], [ca * r1, .05, sa * r1], [.4, .75, 1, .5],
            [0, 0, (r0 - 12.5) / 60, 0], [0, 0, (r1 - 12.5) / 60, 0]);
      }
    }

    // the shield: a unit hemisphere, scaled in the shader
    var MER = 20, PAR = 10, ST = 48;
    for (var mi = 0; mi < MER; mi++) {
      var ph = mi / MER * Math.PI * 2;
      for (var k2 = 0; k2 < ST / 2; k2++) {
        var t0 = k2 / (ST / 2) * Math.PI / 2, t1 = (k2 + 1) / (ST / 2) * Math.PI / 2;
        var P0 = [Math.cos(t0) * Math.cos(ph), Math.sin(t0), Math.cos(t0) * Math.sin(ph)];
        var P1 = [Math.cos(t1) * Math.cos(ph), Math.sin(t1), Math.cos(t1) * Math.sin(ph)];
        seg(dome, P0, P1, [.45, .78, 1, .26], [0, 0, P0[1], 0], [0, 0, P1[1], 0]);
      }
    }
    for (var pi = 1; pi < PAR; pi++) {
      var el2 = pi / PAR * Math.PI / 2, cy = Math.sin(el2), rr = Math.cos(el2);
      for (var k3 = 0; k3 < ST; k3++) {
        var b0 = k3 / ST * Math.PI * 2, b1 = (k3 + 1) / ST * Math.PI * 2;
        seg(dome, [Math.cos(b0) * rr, cy, Math.sin(b0) * rr], [Math.cos(b1) * rr, cy, Math.sin(b1) * rr],
            [.45, .78, 1, .22], [0, 0, cy, 0], [0, 0, cy, 0]);
      }
    }

    // points: roof nodes and atmospheric dust
    var pts = [];
    nodes.forEach(function (n) { pts.push(n.p[0], n.p[1], n.p[2], .55, .82, 1, .9, n.infect, n.dc, 2.4, 0); });
    for (var u2 = 0; u2 < Q.dust; u2++) {
      var ang = R() * Math.PI * 2, rad = Math.sqrt(R()) * 160, px = Math.cos(ang) * rad, pz = Math.sin(ang) * rad;
      pts.push(px, R() * 90, pz, .4, .6, 1, .25 + R() * .3, NEVER, rad, .5 + R() * .7, 0);
    }

    W.guard = [0, 1, 2].map(function (k) { return new Float32Array(guardian(k, seg)); });
    W.grid = new Float32Array(grid.concat(bld));
    W.arcV = new Float32Array(arcs);
    W.plat = new Float32Array(plat);
    W.dome = new Float32Array(dome);
    W.pts = new Float32Array(pts);
    W.nodes = nodes;

    // requests that meet the shield (deterministic)
    var RQ = rng(7), reqs = [];
    for (var n2 = 0; n2 < Q.requests; n2++) {
      var th = RQ() * Math.PI * 2, el3 = .08 + RQ() * .9;
      var dir = [Math.cos(el3) * Math.cos(th), Math.sin(el3), Math.cos(el3) * Math.sin(th)];
      var rq = { dir: dir, t0: S.shield + .9 + RQ() * 1.9, bad: RQ() < .38, seed: (RQ() * 1e9) | 0 };
      if (n2 === 0) { rq = { dir: norm([.18, .42, 1]), t0: S.shield + .35, bad: true, seed: 4242, hero: true }; }
      rq.hit = null;
      if (rq.bad) {                      // first moment it meets the dome
        for (var tt = rq.t0; tt < rq.t0 + 3; tt += 1 / 120) {
          if (reqR(rq, tt) <= domeR(tt)) { rq.hit = tt; break; }
        }
      }
      reqs.push(rq);
    }
    W.reqs = reqs;
    W.firstHit = reqs[0].hit;
    // Time stretches around the first strike: this story window plays K
    // times slower. warp() maps real seconds to story seconds; unwarp() back.
    TW.a = W.firstHit - .12; TW.b = W.firstHit + .33;

    // What the resolver would write as each request meets the shield.
    // Reasons name the real modules; addresses are documentation ranges.
    var BADN = [["paypa1-secure-login.example", "look-alike"], ["free-gift-claim.example", "threat feed"],
                ["xk2q9vbz7rtw.example", "DGA model"], ["parcel-reschedule.example", "domain age"],
                ["micros0ft-verify.example", "look-alike"], ["sync-node-c2.example", "beaconing"],
                ["wallet-unlock-now.example", "threat feed"], ["login-desk-update.example", "RDAP: new"]];
    var GOODN = [["docs.example", "203.0.113.24"], ["mail.example", "203.0.113.9"], ["news.example", "198.51.100.7"],
                 ["maps.example", "198.51.100.40"], ["school.example", "203.0.113.61"], ["weather.example", "198.51.100.12"],
                 ["shop.example", "203.0.113.88"], ["music.example", "198.51.100.23"]];
    var nb = 0, ng = 0, ev = [];
    reqs.forEach(function (rq) {
      var when = rq.hit;
      if (!rq.bad) {
        when = null;
        for (var tt = rq.t0; tt < rq.t0 + 3; tt += 1 / 120) if (reqR(rq, tt) <= domeR(tt)) { when = tt; break; }
      }
      if (when !== null) ev.push({ t: when, bad: rq.bad });
    });
    // names are given in time order, so neighbouring lines never repeat
    W.log = ev.sort(function (a, b) { return a.t - b.t; }).map(function (e) {
      var row = e.bad ? BADN[nb++ % BADN.length] : GOODN[ng++ % GOODN.length];
      return { t: e.t, bad: e.bad, name: row[0], ans: e.bad ? "NXDOMAIN · " + row[1] : row[1] };
    });

    // four corrupted links that carry a name tag during the invasion
    var TAGN = ["paypa1-secure-login.example", "xk2q9vbz7rtw.example", "free-gift-claim.example", "wallet-unlock-now.example"];
    var cand = W.arcs.filter(function (a) { return a.infect > S.invade + .6 && a.infect < S.invade + 1.9 && a.dm > 30; });
    W.tags = [];
    for (var ti = 0; ti < 4 && cand.length; ti++) {
      var pick = cand.splice(Math.floor(cand.length * ((ti * .37 + .11) % 1)), 1)[0];
      W.tags.push({ arc: pick, name: TAGN[ti], t: S.invade + .9 + ti * .45 });
    }
  }
  // A cloaked sentinel: a lathed silhouette (cloak, shoulders, hood), a
  // visor slit, a halo, and an emblem that says what this guardian does.
  // Local space: feet at y 0, facing +z. info = (0, 0, height 0..1, accent).
  function guardian(kind, seg) {
    // cloak flaring to the ground, broad shoulders, a deep hood (no neck)
    var out = [], H = 9.5, PROF = [[0, 2.35], [1.2, 2.0], [2.5, 1.7], [3.8, 1.48], [4.9, 1.44], [5.8, 1.58],
      [6.5, 1.86], [6.95, 1.7], [7.35, 1.18], [7.8, 1.0], [8.4, .96], [8.95, .8], [9.3, .48], [9.5, .04]];
    var Z = .7, SEG = 30, MER = 22;
    function pt(y, r, a) { return [Math.cos(a) * r, y, Math.sin(a) * r * Z]; }
    function inf(y, w) { return [0, 0, Math.min(1, y / H), w]; }
    PROF.forEach(function (pr, k) {
      var y = pr[0], r = pr[1], shoulder = k === 6, col = shoulder ? [.7, .88, 1, .55] : [.5, .72, 1, k === 0 ? .4 : .14];
      for (var j = 0; j < SEG; j++) {
        var a0 = j / SEG * 6.2832, a1 = (j + 1) / SEG * 6.2832;
        seg(out, pt(y, r, a0), pt(y, r, a1), col, inf(y, shoulder ? .85 : .65), inf(y, shoulder ? .85 : .65));
      }
      if (k + 1 < PROF.length) {
        var y2 = PROF[k + 1][0], r2 = PROF[k + 1][1];
        for (var m = 0; m < MER; m++) {
          // drapery: long vertical folds; the two at the front edge of the cloak are brighter
          var am = m / MER * 6.2832 + .11, edge = m === 5 || m === 6 ? 1 : 0;
          seg(out, pt(y, r, am), pt(y2, r2, am), [.5, .74, 1, edge ? .6 : .32], inf(y, edge ? .9 : .65), inf(y2, edge ? .9 : .65));
        }
      }
    });
    // visor: a bright slit across the front of the hood
    [8.32, 8.4, 8.48].forEach(function (y, k) {
      for (var j = 0; j < 8; j++) {
        var a0 = 1.08 + j / 8 * .98, a1 = 1.08 + (j + 1) / 8 * .98;
        seg(out, pt(y, .97, a0), pt(y, .97, a1), [1, 1, 1, k === 1 ? 1 : .5], inf(y, .9), inf(y, .9));
      }
    });
    // halo, and a ring of light at the feet
    for (var h = 0; h < 36; h++) {
      var b0 = h / 36 * 6.2832, b1 = (h + 1) / 36 * 6.2832;
      seg(out, [Math.cos(b0) * 1.0, 10.15, Math.sin(b0) * 1.0], [Math.cos(b1) * 1.0, 10.15, Math.sin(b1) * 1.0], [1, 1, 1, .75], inf(H, 1), inf(H, 1));
      seg(out, [Math.cos(b0) * 2.7, .04, Math.sin(b0) * 2.7], [Math.cos(b1) * 2.7, .04, Math.sin(b1) * 2.7], [1, 1, 1, .45], inf(0, 1), inf(0, 1));
    }
    // the emblem, floating just in front of the chest
    var ez = 1.5 * Z + .3, ey = 5.4, S2 = .6, E = [];
    function ln(x0, y0, x1, y1) { E.push([[x0 * S2, ey + y0 * S2, ez], [x1 * S2, ey + y1 * S2, ez]]); }
    function circ(cx, cy, r, n) { for (var c = 0; c < n; c++) { var q0 = c / n * 6.2832, q1 = (c + 1) / n * 6.2832; ln(cx + Math.cos(q0) * r, cy + Math.sin(q0) * r, cx + Math.cos(q1) * r, cy + Math.sin(q1) * r); } }
    if (kind === 0) {               // network: three linked nodes
      var N3 = [[-.5, -.3], [.5, -.3], [0, .5]];
      N3.forEach(function (n, k) { circ(n[0], n[1], .16, 12); var o = N3[(k + 1) % 3]; ln(n[0], n[1], o[0], o[1]); });
    } else if (kind === 1) {        // intelligence: a neural hexagon
      for (var k = 0; k < 6; k++) {
        var h0 = k / 6 * 6.2832 + .5236, h1 = (k + 1) / 6 * 6.2832 + .5236;
        ln(Math.cos(h0) * .6, Math.sin(h0) * .6, Math.cos(h1) * .6, Math.sin(h1) * .6);
        ln(Math.cos(h0) * .6, Math.sin(h0) * .6, 0, 0);
        ln(Math.cos(h0 - .5236) * .3, Math.sin(h0 - .5236) * .3, Math.cos(h1 - .5236) * .3, Math.sin(h1 - .5236) * .3);
      }
      circ(0, 0, .1, 10);
    } else {                        // security: a shield with a check
      var SH = [[0, .62], [.5, .44], [.46, -.08], [0, -.64], [-.46, -.08], [-.5, .44], [0, .62]];
      for (var k2 = 0; k2 < SH.length - 1; k2++) ln(SH[k2][0], SH[k2][1], SH[k2 + 1][0], SH[k2 + 1][1]);
      ln(-.22, 0, -.05, -.18); ln(-.05, -.18, .26, .2);
    }
    E.forEach(function (e) { seg(out, e[0], e[1], [1, 1, 1, .95], inf(ey, 1), inf(ey, 1)); });
    // the emblem again, centred, so a copy can fly to the core
    W.emb = W.emb || [];
    W.emb[kind] = E.map(function (e) { return [[e[0][0], e[0][1] - ey], [e[1][0], e[1][1] - ey]]; });
    return out;
  }

  // Where a guardian is at time t: gliding in from deep in the city, then
  // hovering on the platform, always facing the camera.
  function gPlace(i, t, cam) {
    var g = G[i], e = ENTER[i], out = norm([g[0], 0, g[2]]), run = 1 - easeOut((t - e + .1) / .9);
    var p = [g[0] + out[0] * 26 * run, .2 + .14 * Math.sin(t * 1.7 + i * 2.1), g[2] + out[2] * 26 * run];
    return { p: p, yaw: Math.atan2(cam[0] - p[0], cam[2] - p[2]), rev: (t - e + .05) / .7 * 1.08, a: 1 - smooth(15.2, 16.0, t) };
  }
  function gLocal(gp, v) {
    var c = Math.cos(gp.yaw), s = Math.sin(gp.yaw);
    return [v[0] * c + v[2] * s + gp.p[0], v[1] + gp.p[1], -v[0] * s + v[2] * c + gp.p[2]];
  }

  var TW = { a: 1e9, b: 1e9, k: 3.2 };
  function warp(r) {
    if (r < TW.a) return r;
    if (r < TW.a + (TW.b - TW.a) * TW.k) return TW.a + (r - TW.a) / TW.k;
    return r - (TW.b - TW.a) * (TW.k - 1);
  }
  function unwarp(t) {
    if (t < TW.a) return t;
    if (t < TW.b) return TW.a + (t - TW.a) * TW.k;
    return t + (TW.b - TW.a) * (TW.k - 1);
  }

  function domeR(t) { return DOME_R * easeOut((t - S.shield) / 1.3); }
  function reqR(rq, t) { return 230 - 150 * (t - rq.t0); }

  /* -- camera ------------------------------------------------------------------ */

  var KEYS = [];
  function key(t, p, c) { KEYS.push([t, p, c]); }
  function buildCamera() {
    KEYS = [];
    key(0, [0, 26, 74], CORE);
    key(1.8, [0, 26.6, 15], CORE);
    key(2.6, [62, 72, 118], [0, 8, 0]);
    key(3.5, [112, 30, 34], [-12, 10, -10]);
    key(4.5, [58, 13, -72], [-34, 9, -6]);
    G.forEach(function (g, i) {
      var out = norm([g[0], 0, g[2]]), side = cross([0, 1, 0], out), e = ENTER[i];
      key(e - .15, [g[0] + out[0] * 17 + side[0] * 2.5, 1.4, g[2] + out[2] * 17 + side[2] * 2.5], [g[0], 5.8, g[2]]);
      key(e + .85, [g[0] + out[0] * 14 - side[0] * 1.2, 1.8, g[2] + out[2] * 14 - side[2] * 1.2], [g[0], 6.0, g[2]]);
    });
    for (var k = 0; k <= 8; k++) {
      var a = (200 + k * 17) * Math.PI / 180;
      key(S.assemble + k * .25, [Math.sin(a) * 31, 2.6 + k * .25, Math.cos(a) * 31], [0, 6.2, 0]);
    }
    key(12.5, [0, 70, 178], [0, 26, 0]);
    key(14.3, [0, 58, 150], [0, 30, 0]);
    key(15.6, [0, 31, 40], CORE);
    key(16.6, [0, 30, 34], CORE);
    key(30, [0, 30, 33], CORE);
  }
  function camAt(t) {
    var i = 0;
    while (i < KEYS.length - 2 && KEYS[i + 1][0] <= t) i++;
    var k0 = KEYS[Math.max(0, i - 1)], k1 = KEYS[i], k2 = KEYS[i + 1], k3 = KEYS[Math.min(KEYS.length - 1, i + 2)];
    var u = clamp((t - k1[0]) / (k2[0] - k1[0]), 0, 1);
    function cr(j, idx) {
      var p0 = k0[j][idx], p1 = k1[j][idx], p2 = k2[j][idx], p3 = k3[j][idx];
      return .5 * (2 * p1 + (-p0 + p2) * u + (2 * p0 - 5 * p1 + 4 * p2 - p3) * u * u + (-p0 + 3 * p1 - 3 * p2 + p3) * u * u * u);
    }
    var p = [cr(1, 0), Math.max(.6, cr(1, 1)), cr(1, 2)], c = [cr(2, 0), cr(2, 1), cr(2, 2)];
    return { p: p, c: c };
  }

  /* -- WebGL ----------------------------------------------------------------------- */

  var gl = null, P = {}, BUF = {}, dynL = null, dynP = null;

  var LINE_VS = [
    "attribute vec3 aPos; attribute vec4 aCol; attribute vec4 aInfo;",
    "uniform mat4 uVP; uniform vec3 uCam; uniform float uTime, uRevealR, uShieldR, uSpoke, uKind, uBright, uDome;",
    "uniform vec3 uOff, uGCol; uniform float uYaw, uGRev, uGA;",
    "varying vec4 vCol;",
    "void main(){",
    "  vec3 p = aPos; vec3 c = aCol.rgb; float a = aCol.a;",
    "  if (uKind == 5.0) {",
    "    float cy = cos(uYaw), sy = sin(uYaw);",
    "    p = vec3(aPos.x * cy + aPos.z * sy, aPos.y, -aPos.x * sy + aPos.z * cy) + uOff;",
    "    c = mix(c, uGCol, aInfo.w);",
    "    float e = smoothstep(0.05, 0.0, abs(aInfo.z - uGRev)) * step(uGRev, 1.04);",
    "    a = (a * step(aInfo.z, uGRev) * (0.85 + 0.15 * sin(uTime * 3.0 + aInfo.z * 20.0)) + e) * uGA;",
    "    c = mix(c, vec3(0.92, 0.98, 1.0), e);",
    "  }",
    "  if (uKind > 2.5 && uKind < 3.5) {",
    "    p = aPos * uShieldR;",
    "    float band = abs(aInfo.z - fract(uTime * 0.42));",
    "    a *= uDome * (0.55 + 2.2 * smoothstep(0.07, 0.0, band));",
    "  }",
    "  if (uKind < 2.5 && uKind > -0.5 && uKind != 2.0) a *= smoothstep(uRevealR, uRevealR - 25.0, aInfo.y);",
    "  if (uKind > 0.5 && uKind < 1.5) {",
    "    float inf = step(aInfo.x, uTime) * step(uShieldR, aInfo.y);",
    "    float pulse = smoothstep(0.09, 0.0, abs(fract(uTime * 0.55 + aInfo.w) - aInfo.z));",
    "    c = mix(c, vec3(1.0, 0.2, 0.18), inf);",
    "    a = a * (1.0 + inf * 0.9) + pulse * 0.4 * (1.0 + inf);",
    "  }",
    "  if (uKind == 2.0) { float lit = smoothstep(aInfo.z - 0.12, aInfo.z, uSpoke); a *= 0.1 + 1.5 * lit; }",
    "  float d = distance(p, uCam);",
    "  a *= clamp(1.0 - (d - 170.0) / 330.0, 0.0, 1.0);",
    "  vCol = vec4(c * uBright, a);",
    "  gl_Position = uVP * vec4(p, 1.0);",
    "}"].join("\n");
  var LINE_FS = "precision mediump float; varying vec4 vCol; void main(){ gl_FragColor = vCol; }";

  var PT_VS = [
    "attribute vec3 aPos; attribute vec4 aCol; attribute vec4 aInfo;",
    "uniform mat4 uVP; uniform vec3 uCam; uniform float uTime, uRevealR, uShieldR, uPx, uBright;",
    "varying vec4 vCol;",
    "void main(){",
    "  gl_Position = uVP * vec4(aPos, 1.0);",
    "  float d = max(distance(aPos, uCam), 0.5);",
    "  vec3 c = aCol.rgb; float a = aCol.a;",
    "  if (aInfo.w < 0.5) {",
    "    a *= smoothstep(uRevealR, uRevealR - 25.0, aInfo.y);",
    "    float inf = step(aInfo.x, uTime) * step(uShieldR, aInfo.y);",
    "    c = mix(c, vec3(1.0, 0.3, 0.26), inf);",
    "  }",
    "  a *= clamp(1.0 - (d - 170.0) / 330.0, 0.0, 1.0);",
    "  gl_PointSize = clamp(aInfo.z * uPx / d, 1.0, 96.0);",
    "  vCol = vec4(c * uBright, a);",
    "}"].join("\n");
  var PT_FS = [
    "precision mediump float; varying vec4 vCol;",
    "void main(){",
    "  vec2 q = gl_PointCoord - 0.5; float r = length(q) * 2.0;",
    "  if (r > 1.0) discard;",
    "  float k = exp(-r * r * 5.0), core = smoothstep(0.32, 0.0, r);",
    "  gl_FragColor = vec4(vCol.rgb * (1.0 + core), vCol.a * (k + core * 0.6));",
    "}"].join("\n");


  function shader(type, src) {
    var s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s);
    if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s));
    return s;
  }
  function program(vs, fs, attrs, unis) {
    var p = gl.createProgram();
    gl.attachShader(p, shader(gl.VERTEX_SHADER, vs)); gl.attachShader(p, shader(gl.FRAGMENT_SHADER, fs));
    gl.linkProgram(p);
    if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(p));
    var o = { p: p, a: {}, u: {} };
    attrs.forEach(function (n) { o.a[n] = gl.getAttribLocation(p, n); });
    unis.forEach(function (n) { o.u[n] = gl.getUniformLocation(p, n); });
    return o;
  }
  function staticBuf(data) { var b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW); return { b: b, n: data.length / 11 }; }

  function initGL() {
    gl = el.gl.getContext("webgl", { antialias: true, alpha: true, premultipliedAlpha: true, powerPreference: "low-power" });
    if (!gl) throw new Error("no webgl");
    P.line = program(LINE_VS, LINE_FS, ["aPos", "aCol", "aInfo"], ["uVP", "uCam", "uTime", "uRevealR", "uShieldR", "uSpoke", "uKind", "uBright", "uDome", "uOff", "uGCol", "uYaw", "uGRev", "uGA"]);
    P.pt = program(PT_VS, PT_FS, ["aPos", "aCol", "aInfo"], ["uVP", "uCam", "uTime", "uRevealR", "uShieldR", "uPx", "uBright"]);
    BUF.grid = staticBuf(W.grid); BUF.arcs = staticBuf(W.arcV); BUF.plat = staticBuf(W.plat);
    BUF.dome = staticBuf(W.dome); BUF.pts = staticBuf(W.pts);
    dynL = { b: gl.createBuffer(), data: new Float32Array(11 * 2400), n: 0 };
    dynP = { b: gl.createBuffer(), data: new Float32Array(11 * 4000), n: 0 };
    gl.bindBuffer(gl.ARRAY_BUFFER, dynL.b); gl.bufferData(gl.ARRAY_BUFFER, dynL.data.byteLength, gl.DYNAMIC_DRAW);
    gl.bindBuffer(gl.ARRAY_BUFFER, dynP.b); gl.bufferData(gl.ARRAY_BUFFER, dynP.data.byteLength, gl.DYNAMIC_DRAW);
    BUF.guard = W.guard.map(staticBuf);
    gl.disable(gl.DEPTH_TEST);
  }

  function bindAttribs(prog, buf) {
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.enableVertexAttribArray(prog.a.aPos); gl.vertexAttribPointer(prog.a.aPos, 3, gl.FLOAT, false, 44, 0);
    gl.enableVertexAttribArray(prog.a.aCol); gl.vertexAttribPointer(prog.a.aCol, 4, gl.FLOAT, false, 44, 12);
    gl.enableVertexAttribArray(prog.a.aInfo); gl.vertexAttribPointer(prog.a.aInfo, 4, gl.FLOAT, false, 44, 28);
  }

  /* -- dynamic things, all functions of t ------------------------------------------ */

  function pushL(p, q, c, a) {
    var d = dynL.data, o = dynL.n * 11;
    if (dynL.n + 2 > 2400) return;
    d.set([p[0], p[1], p[2], c[0], c[1], c[2], a, 0, 0, 0, 0, q[0], q[1], q[2], c[0], c[1], c[2], a, 0, 0, 0, 0], o);
    dynL.n += 2;
  }
  function pushP(p, c, a, size) {
    if (dynP.n >= 4000 || a <= .003) return;
    dynP.data.set([p[0], p[1], p[2], c[0], c[1], c[2], a, 0, 0, size, 1], dynP.n * 11);
    dynP.n++;
  }
  function ring(cx, cy, cz, r, c, a, n) {
    for (var k = 0; k < n; k++) {
      var a0 = k / n * 6.2832, a1 = (k + 1) / n * 6.2832;
      pushL([cx + Math.cos(a0) * r, cy, cz + Math.sin(a0) * r], [cx + Math.cos(a1) * r, cy, cz + Math.sin(a1) * r], c, a);
    }
  }
  function bez(a, t) {
    var v = 1 - t;
    return [v * v * a.A[0] + 2 * v * t * a.M[0] + t * t * a.B[0], v * v * a.A[1] + 2 * v * t * a.M[1] + t * t * a.B[1], v * v * a.A[2] + 2 * v * t * a.M[2] + t * t * a.B[2]];
  }

  var BLUE = [.45, .8, 1], WHITE = [.85, .95, 1], RED = [1, .25, .22], GREEN = [.45, 1, .7];

  function dynamic(t) {
    dynL.n = 0; dynP.n = 0;
    var Rd = t >= S.shield ? domeR(t) : 0;

    // the first particle
    if (t < 2.9) {
      var flash = smooth(1.5, 1.95, t) * (1 - smooth(1.95, 2.8, t));
      pushP(CORE, WHITE, clamp(.35 + t * .4, 0, 1) * (1 - smooth(2.2, 2.9, t)), 1.2 + flash * 14);
      pushP(CORE, BLUE, .5 * (1 - smooth(2.0, 2.9, t)), 4 + flash * 40);
    }
    // the core returns as the shield's heart, and as the logo's source
    if (t > S.assemble + 1.4) {
      var on = smooth(S.assemble + 1.4, S.shield, t) * (1 - smooth(16.2, 16.9, t));
      pushP([0, 6.6, 0], WHITE, on, 3 + 2 * Math.sin(t * 6));
      pushP(CORE, WHITE, smooth(S.reveal, S.reveal + .6, t) * (1 - smooth(15.4, 16.2, t)), 3 + 10 * smooth(S.reveal, 15.2, t));
    }

    // invasion: the red signal arrives, then corruption moves along links
    if (t > S.invade - .1 && t < S.invade + .9) {
      var u = easeIO((t - S.invade + .1) / .9), from = [-260, 90, -200];
      for (var k = 0; k < 10; k++) {
        var uk = clamp(u - k * .02, 0, 1);
        pushP([from[0] + (W.entry[0] - from[0]) * uk, from[1] + (W.entry[1] - from[1]) * uk, from[2] + (W.entry[2] - from[2]) * uk], RED, (1 - k / 10) * .9, 3.2 - k * .2);
      }
    }
    var corrupted = 0;
    for (var i = 0; i < W.arcs.length; i++) {
      var a = W.arcs[i];
      if (t < a.infect || a.dm <= Rd) continue;
      corrupted++;
      if (i % 2) continue;
      var pp = ((t - a.infect) * .7 + a.w) % 1;
      pushP(bez(a, pp), RED, .9, 2.2);
    }

    // entrances: a beam from the sky and a shock ring on the ground
    G.forEach(function (g, gi) {
      var e = ENTER[gi], k2 = t - e;
      if (k2 > -.25 && k2 < 1.1) {
        var beam = k2 < 0 ? smooth(-.25, 0, k2) : Math.exp(-k2 * 4);
        pushL([g[0], 160, g[2]], [g[0], 0, g[2]], WHITE, beam);
        pushL([g[0] + .25, 160, g[2]], [g[0] + .25, 0, g[2]], BLUE, beam * .6);
        pushP([g[0], .3, g[2]], WHITE, beam, 6 + 10 * beam);
      }
      if (k2 > 0 && k2 < 1.2) {
        ring(g[0], .1, g[2], 1 + k2 * 13, BLUE, (1 - k2 / 1.2) * .9, 48);
        ring(g[0], .1, g[2], .5 + k2 * 7, WHITE, (1 - k2 / 1.2) * .5, 40);
      }
    });

    // the guardians' inner light: emblem and visor glow
    G.forEach(function (g, i) {
      var gp = gPlace(i, t, CAM ? CAM.p : [0, 0, 0]);
      if (gp.rev < .6 || gp.a <= 0) return;
      var on = smooth(.6, 1.0, gp.rev) * gp.a, pulse = .85 + .15 * Math.sin(t * 4 + i);
      pushP(gLocal(gp, [0, 5.4, 1.4]), GCOL[i], .5 * on * pulse, 2.4);
      pushP(gLocal(gp, [0, 8.4, .72]), WHITE, .6 * on, .8);
      if (t - ENTER[i] < 1.2) {            // sparks rising as it forms
        var SR = rng(40 + i);
        for (var k = 0; k < 12; k++) {
          var life = (t - ENTER[i] - SR() * .6) / 1.0;
          if (life < 0 || life > 1) continue;
          var ang = SR() * 6.28, rr = 1 + SR() * 1.5;
          pushP(gLocal(gp, [Math.cos(ang) * rr, life * 10, Math.sin(ang) * rr * .7]), GCOL[i], (1 - life) * .7, .4);
        }
      }
    });

    // assembly: each guardian sends its emblem into the core
    var cenP = [0, 6.6, 0], camP = CAM ? CAM.p : [0, 20, 60];
    G.forEach(function (g, i) {
      var t0 = S.assemble + .45 + i * .2, u = (t - t0) / .9;
      if (u < 0 || u > 1.25) return;
      var gp = gPlace(i, t0, camP), chest = gLocal(gp, [0, 5.4, 1.4]);
      if (u <= 1) {
        var eu = easeIO(u), lift = Math.sin(Math.PI * u) * 4.5;
        var cp = [chest[0] + (cenP[0] - chest[0]) * eu, chest[1] + (cenP[1] - chest[1]) * eu + lift, chest[2] + (cenP[2] - chest[2]) * eu];
        var fw = norm([camP[0] - cp[0], 0, camP[2] - cp[2]]), rt = cross([0, 1, 0], fw);
        var sc = (1 + Math.sin(Math.PI * u) * .9) * .62 * (1 - .5 * eu);
        W.emb[i].forEach(function (sg) {
          pushL([cp[0] + rt[0] * sg[0][0] * sc, cp[1] + sg[0][1] * sc, cp[2] + rt[2] * sg[0][0] * sc],
                [cp[0] + rt[0] * sg[1][0] * sc, cp[1] + sg[1][1] * sc, cp[2] + rt[2] * sg[1][0] * sc], GCOL[i], 1);
        });
        pushP(cp, GCOL[i], .8, 3.4);
        for (var tr = 1; tr <= 6; tr++) {        // a short trail behind it
          var ut = clamp(u - tr * .035, 0, 1), et = easeIO(ut), lt = Math.sin(Math.PI * ut) * 4.5;
          pushP([chest[0] + (cenP[0] - chest[0]) * et, chest[1] + (cenP[1] - chest[1]) * et + lt, chest[2] + (cenP[2] - chest[2]) * et], GCOL[i], .5 * (1 - tr / 7), 1.6);
        }
      } else {                                    // arrival: the core flares in its colour
        var k3 = (u - 1) / .25;
        pushP(cenP, GCOL[i], (1 - k3) * .9, 6 + 10 * k3);
      }
    });

    // then the three are linked, and to the core
    var link = smooth(S.assemble + 1.45, S.assemble + 1.85, t) * (1 - smooth(16.0, 16.8, t));
    if (link > 0) {
      var top = G.map(function (g) { return [g[0], 5.6, g[2]]; }), cen = [0, 6.6, 0];
      for (var j = 0; j < 3; j++) {
        pushL(top[j], top[(j + 1) % 3], BLUE, link * .8);
        pushL(top[j], cen, WHITE, link * .7);
        for (var s = 0; s < 3; s++) {          // energy running inward
          var f = ((t * 1.3 + s / 3 + j * .17) % 1);
          pushP([top[j][0] + (cen[0] - top[j][0]) * f, top[j][1] + (cen[1] - top[j][1]) * f, top[j][2] + (cen[2] - top[j][2]) * f], WHITE, link, 1.6);
        }
      }
      // activation: the column of light that becomes the shield
      var col = smooth(S.shield - .6, S.shield - .1, t);
      if (col > 0) {
        var fade = 1 - .7 * smooth(S.shield + .4, S.shield + 1.6, t);
        pushL([0, 0, 0], [0, 190 * col, 0], WHITE, fade);
        pushL([.4, 0, 0], [.4, 190 * col, 0], BLUE, fade * .7);
        pushL([-.4, 0, 0], [-.4, 190 * col, 0], BLUE, fade * .7);
        if (t < S.shield + 1.4) ring(0, .2, 0, Rd * .98 + .5, WHITE, .5 * (1 - smooth(S.shield + .8, S.shield + 1.4, t)), 96);
      }
    }

    // the first strike: a ripple runs across the dome from the impact
    if (W.firstHit && t > W.firstHit && t < W.firstHit + 1.2) {
      var age2 = t - W.firstHit, n0 = W.reqs[0].dir, ub = norm(cross(n0, [0, 1, 0])), vb = cross(n0, ub);
      for (var rr2 = 0; rr2 < 3; rr2++) {
        var th2 = age2 * 1.0 + rr2 * .07, fa = (1 - age2 / 1.2) * (1 - rr2 * .25);
        if (th2 <= 0) continue;
        for (var q = 0; q < 56; q++) {
          var f0 = q / 56 * 6.2832, f1 = (q + 1) / 56 * 6.2832;
          var d0 = [n0[0] * Math.cos(th2) + Math.sin(th2) * (Math.cos(f0) * ub[0] + Math.sin(f0) * vb[0]), n0[1] * Math.cos(th2) + Math.sin(th2) * (Math.cos(f0) * ub[1] + Math.sin(f0) * vb[1]), n0[2] * Math.cos(th2) + Math.sin(th2) * (Math.cos(f0) * ub[2] + Math.sin(f0) * vb[2])];
          var d1 = [n0[0] * Math.cos(th2) + Math.sin(th2) * (Math.cos(f1) * ub[0] + Math.sin(f1) * vb[0]), n0[1] * Math.cos(th2) + Math.sin(th2) * (Math.cos(f1) * ub[1] + Math.sin(f1) * vb[1]), n0[2] * Math.cos(th2) + Math.sin(th2) * (Math.cos(f1) * ub[2] + Math.sin(f1) * vb[2])];
          if (d0[1] < 0 && d1[1] < 0) continue;
          pushL([d0[0] * Rd, Math.max(0, d0[1]) * Rd, d0[2] * Rd], [d1[0] * Rd, Math.max(0, d1[1]) * Rd, d1[2] * Rd], rr2 ? BLUE : WHITE, fa);
        }
      }
      var hp2 = [n0[0] * Rd, n0[1] * Rd, n0[2] * Rd];
      pushP(hp2, WHITE, Math.exp(-age2 * 3), 14 * Math.exp(-age2 * 2) + 2);
    }

    // the shield at work: every request checked where it meets the dome
    var seen = 0, blocked = 0, passed = 0;
    if (t > S.shield) {
      W.reqs.forEach(function (rq) {
        if (t < rq.t0) return;
        var r = reqR(rq, t);
        if (rq.bad) {
          if (rq.hit !== null && t >= rq.hit) {
            seen++; blocked++;
            var age = t - rq.hit;
            if (age < 1) {
              var hr = reqR(rq, rq.hit), hp = [rq.dir[0] * hr, rq.dir[1] * hr, rq.dir[2] * hr], sr = rng(rq.seed);
              pushP(hp, [1, .55, .4], (1 - age) * .9, 5 * (1 - age) + 2);
              for (var n = 0; n < 12; n++) {
                var dv = norm([rq.dir[0] + (sr() - .5) * 1.6, rq.dir[1] + (sr() - .5) * 1.6, rq.dir[2] + (sr() - .5) * 1.6]);
                var sp = 14 + sr() * 30, dd = sp * age * (1 - age * .45);
                pushP([hp[0] + dv[0] * dd, hp[1] + dv[1] * dd - 6 * age * age, hp[2] + dv[2] * dd], RED, (1 - age) * .85, 1.5);
              }
            }
            return;
          }
          if (r < 240) {
            var bp = [rq.dir[0] * r, rq.dir[1] * r, rq.dir[2] * r], tail = [rq.dir[0] * (r + 10), rq.dir[1] * (r + 10), rq.dir[2] * (r + 10)];
            if (rq.hero) {
              var tail2 = [rq.dir[0] * (r + 26), rq.dir[1] * (r + 26), rq.dir[2] * (r + 26)];
              pushP(bp, RED, 1, 4.2); pushP(bp, WHITE, .8, 1.4); pushL(bp, tail2, RED, .9);
            } else { pushP(bp, RED, .95, 2.6); pushL(bp, tail, RED, .5); }
          }
        } else {
          if (r <= 18) return;
          var crossed = Rd > 0 && r <= Rd;
          if (crossed) { seen++; passed++; }
          var gp = [rq.dir[0] * r, rq.dir[1] * r, rq.dir[2] * r], gt = [rq.dir[0] * (r + 8), rq.dir[1] * (r + 8), rq.dir[2] * (r + 8)];
          var alpha = crossed ? clamp((r - 18) / 50, 0, 1) : .85;
          pushP(gp, crossed ? GREEN : BLUE, alpha, 2.2); pushL(gp, gt, crossed ? GREEN : BLUE, alpha * .45);
        }
      });
    }
    return { corrupted: corrupted, seen: seen, blocked: blocked, passed: passed };
  }

  /* -- drawing --------------------------------------------------------------------- */

  var CW = 0, CH = 0, VP = null, CAM = null, lastStats = null;

  function resize() {
    var w = intro.clientWidth, h = intro.clientHeight;
    CW = Math.round(w * Q.dpr); CH = Math.round(h * Q.dpr);
    el.gl.width = CW; el.gl.height = CH;
    el.fx.width = Math.round(w * Math.min(window.devicePixelRatio || 1, 1.5)); el.fx.height = Math.round(h * Math.min(window.devicePixelRatio || 1, 1.5));
    logoPts = null;
  }

  function draw(t) {
    var asp = CW / CH, fov = (asp < 1 ? 64 : 50) * Math.PI / 180;
    CAM = camAt(t);
    VP = mul(perspective(fov, asp, .4, 900), lookAt(CAM.p, CAM.c, [0, 1, 0]));
    var px = CH / 2 / Math.tan(fov / 2);
    var revealR = 260 * easeOut((t - 1.85) / 1.3);
    var shieldR = t >= S.shield ? domeR(t) : 0;
    var bright = 1 - .78 * smooth(15.0, 16.2, t);
    var spoke = smooth(S.assemble + .2, S.assemble + 1.8, t);
    var domeA = smooth(S.shield, S.shield + .5, t) * (1 - .6 * smooth(15.0, 16.0, t));
    if (W.firstHit && t > W.firstHit) domeA *= 1 + 2.2 * Math.exp(-(t - W.firstHit) * 3.5);

    gl.viewport(0, 0, CW, CH);
    gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT);
    gl.enable(gl.BLEND); gl.blendFunc(gl.SRC_ALPHA, gl.ONE);

    var L = P.line; gl.useProgram(L.p);
    gl.uniformMatrix4fv(L.u.uVP, false, VP); gl.uniform3fv(L.u.uCam, CAM.p);
    gl.uniform1f(L.u.uTime, t); gl.uniform1f(L.u.uRevealR, revealR); gl.uniform1f(L.u.uShieldR, shieldR);
    gl.uniform1f(L.u.uSpoke, spoke); gl.uniform1f(L.u.uBright, bright); gl.uniform1f(L.u.uDome, domeA);
    [[BUF.grid, 0], [BUF.arcs, 1], [BUF.plat, 2]].forEach(function (d) {
      gl.uniform1f(L.u.uKind, d[1]); bindAttribs(L, d[0].b); gl.drawArrays(gl.LINES, 0, d[0].n);
    });

    var stats = dynamic(t);
    var Pp = P.pt; gl.useProgram(Pp.p);
    gl.uniformMatrix4fv(Pp.u.uVP, false, VP); gl.uniform3fv(Pp.u.uCam, CAM.p);
    gl.uniform1f(Pp.u.uTime, t); gl.uniform1f(Pp.u.uRevealR, revealR); gl.uniform1f(Pp.u.uShieldR, shieldR);
    gl.uniform1f(Pp.u.uPx, px); gl.uniform1f(Pp.u.uBright, bright);
    bindAttribs(Pp, BUF.pts.b); gl.drawArrays(gl.POINTS, 0, BUF.pts.n);

    // the guardians
    gl.useProgram(L.p);
    gl.uniform1f(L.u.uKind, 5);
    G.forEach(function (g, i) {
      var gp = gPlace(i, t, CAM.p);
      if (gp.rev <= 0 || gp.a <= 0) return;
      gl.uniform3fv(L.u.uOff, gp.p); gl.uniform1f(L.u.uYaw, gp.yaw); gl.uniform1f(L.u.uGRev, gp.rev);
      gl.uniform3fv(L.u.uGCol, GCOL[i]); gl.uniform1f(L.u.uGA, gp.a);
      bindAttribs(L, BUF.guard[i].b); gl.drawArrays(gl.LINES, 0, BUF.guard[i].n);
    });

    gl.blendFunc(gl.SRC_ALPHA, gl.ONE);
    gl.useProgram(L.p);
    if (domeA > 0) { gl.uniform1f(L.u.uKind, 3); bindAttribs(L, BUF.dome.b); gl.drawArrays(gl.LINES, 0, BUF.dome.n); }
    if (dynL.n) {
      gl.uniform1f(L.u.uKind, 4);
      gl.bindBuffer(gl.ARRAY_BUFFER, dynL.b); gl.bufferSubData(gl.ARRAY_BUFFER, 0, dynL.data.subarray(0, dynL.n * 11));
      bindAttribs(L, dynL.b); gl.drawArrays(gl.LINES, 0, dynL.n);
    }
    if (dynP.n) {
      gl.useProgram(Pp.p);
      gl.bindBuffer(gl.ARRAY_BUFFER, dynP.b); gl.bufferSubData(gl.ARRAY_BUFFER, 0, dynP.data.subarray(0, dynP.n * 11));
      bindAttribs(Pp, dynP.b); gl.drawArrays(gl.POINTS, 0, dynP.n);
    }
    lastStats = stats;
    return stats;
  }

  function project(p) {
    var x = p[0], y = p[1], z = p[2];
    var cx = VP[0] * x + VP[4] * y + VP[8] * z + VP[12], cy = VP[1] * x + VP[5] * y + VP[9] * z + VP[13], cw = VP[3] * x + VP[7] * y + VP[11] * z + VP[15];
    if (cw <= 0) return null;
    return [(cx / cw * .5 + .5) * intro.clientWidth, (1 - (cy / cw * .5 + .5)) * intro.clientHeight];
  }

  /* -- words around the picture ------------------------------------------------------ */

  var SUBS = [
    [.35, 2.45, "Every website starts with a DNS lookup: your device asks where a name lives."],
    [2.95, 5.25, "Attackers register look-alike and throwaway domain names to steal passwords and spread malware."],
    [S.assemble + .2, S.shield + .3, "Before the threat reaches you, we stand in its way."],
    [S.shield + .2, S.shield + 1.05, "Now every request must pass the shield before it gets an answer."]
  ];
  var subNow = "";
  function words(t, st) {
    el.alert.classList.toggle("on", t > S.invade + .35 && t < S.guard - .1);
    el.corrupt.textContent = st.corrupted;
    el.chapter.classList.toggle("on", t > S.guard + .1 && t < ENTER[0] + 1.3);
    for (var i = 0; i < 3; i++) {
      el.roles[i].classList.toggle("on", t > ENTER[i] + .35 && t < ENTER[i] + 1.3);
    }
    el.meter.classList.toggle("on", t > S.shield + .4 && t < S.reveal + .3);

    // the first particle is a query: name it
    var qOn = t > .5 && t < 2.05;
    if (qOn) {
      var qs = project(CORE);
      if (qs) el.qtag.style.transform = "translate(" + Math.round(qs[0]) + "px," + Math.round(qs[1] + 26) + "px) translate(-50%, 0)";
      else qOn = false;
    }
    el.qtag.classList.toggle("on", qOn);

    // the console's pipeline, lit stage by stage while the shield works
    var railOn = t > S.shield + 1.1 && t < S.reveal + .2;
    el.railBox.classList.toggle("on", railOn);
    var stage = railOn ? Math.floor((t - S.shield) * 4.5) % 6 : -1;   // one pass, a short rest, again
    for (var ri = 0; ri < el.rail.length; ri++) el.rail[ri].classList.toggle("on", ri <= stage && stage < 5 || stage === 5);

    // how the first attack was judged, row by row, at the moment it strikes
    var fh = W.firstHit || 99, cardOn = t > fh - .02 && t < S.reveal + .15;
    el.card.classList.toggle("on", cardOn);
    for (var ci = 0; ci < el.cardRows.length; ci++) el.cardRows[ci].classList.toggle("in", t > fh + .04 + ci * .07);
    el.cardR.classList.toggle("in", t > fh + .42);
    el.cardV.classList.toggle("in", t > fh + .55);

    // the attackers' names, riding the links they corrupt
    W.tags.forEach(function (tg, k) {
      var span = el.tags[k], on = t > tg.t && t < S.guard - .15;
      if (on) {
        var sp = project(bez(tg.arc, .5));
        on = !!sp;
        if (sp) { span.textContent = tg.name; span.style.transform = "translate(" + Math.round(sp[0]) + "px," + Math.round(sp[1] - 26) + "px) translate(-50%, 0)"; }
      }
      span.classList.toggle("on", on);
    });

    // the resolver log: the last five requests to meet the shield
    var logOn = t > S.shield + .4 && t < S.reveal + .3;
    el.log.classList.toggle("on", logOn);
    if (logOn) {
      var shown = W.log.filter(function (e) { return e.t <= t; }).slice(-5);
      var key = shown.length ? shown[shown.length - 1].t + ":" + shown.length : "";
      if (key !== el.log._k) {
        el.log._k = key;
        el.logList.innerHTML = shown.slice().reverse().map(function (e) {
          return '<li class="' + (e.bad ? "no" : "ok") + '"><b>' + (e.bad ? "BLOCK" : "ALLOW") + "</b><span>" + e.name +
                 "</span><i>" + (e.bad ? "" : "→ ") + e.ans + "</i></li>";
        }).join("");
      }
    }
    el.seen.textContent = st.seen; el.blocked.textContent = st.blocked; el.passed.textContent = st.passed;
    var line = "";
    SUBS.forEach(function (s) { if (t >= s[0] && t < s[1]) line = s[2]; });
    if (line !== subNow) {
      subNow = line;
      if (line) { el.sub.textContent = line; el.sub.classList.add("on"); } else el.sub.classList.remove("on");
    }
    el.end.classList.toggle("on", t > 15.9);
  }

  /* -- the particle logo (2D canvas) -------------------------------------------------- */

  var fctx = el.fx.getContext("2d"), logoPts = null;
  function buildLogo() {
    var w = el.fx.width, h = el.fx.height, k = w / intro.clientWidth;
    var off = document.createElement("canvas"); off.width = w; off.height = h;
    var c = off.getContext("2d");
    var host = intro.getBoundingClientRect(), lr = el.logo.getBoundingClientRect(), tr = el.title.getBoundingClientRect();
    c.strokeStyle = "#fff"; c.fillStyle = "#fff"; c.lineWidth = 2.2 * k * lr.width / 56;
    var s = lr.width / 28 * k, ox = (lr.left - host.left) * k, oy = (lr.top - host.top) * k;
    c.beginPath(); c.arc(ox + 6 * s, oy + 14 * s, 3.5 * s, 0, 6.2832); c.stroke();
    c.beginPath(); c.arc(ox + 22 * s, oy + 14 * s, 3.5 * s, 0, 6.2832); c.stroke();
    c.beginPath(); c.moveTo(ox + 14 * s, oy + 3 * s); c.lineTo(ox + 14 * s, oy + 25 * s); c.stroke();
    var cs = getComputedStyle(el.title);
    c.font = "300 " + parseFloat(cs.fontSize) * k + "px " + cs.fontFamily;
    try { c.letterSpacing = parseFloat(cs.letterSpacing) * k + "px"; } catch (e) {}
    c.textBaseline = "middle"; c.textAlign = "center";
    var lines = [], txt = el.title.textContent.toUpperCase();
    // the heading may wrap: draw each rendered line where it sits
    var range = document.createRange(); range.selectNodeContents(el.title);
    var rects = Array.prototype.slice.call(range.getClientRects());
    if (rects.length <= 1) lines.push([txt, tr]);
    else {
      var words2 = txt.split(" "), per = Math.ceil(words2.length / rects.length);
      rects.forEach(function (r, i) { lines.push([words2.slice(i * per, (i + 1) * per).join(" "), r]); });
    }
    lines.forEach(function (L) {
      var r = L[1];
      c.fillText(L[0], (r.left - host.left + r.width / 2 + parseFloat(cs.letterSpacing) / 2) * k, (r.top - host.top + r.height / 2) * k);
    });
    var data = c.getImageData(0, 0, w, h).data, pts = [], stp = Math.max(2, Math.round(2.4 * k));
    for (var y = 0; y < h; y += stp) for (var x = 0; x < w; x += stp) if (data[(y * w + x) * 4 + 3] > 120) pts.push([x, y]);
    // keep the count modest, whatever the screen
    var keep = Math.min(1, 2800 / pts.length), RL = rng(5);
    logoPts = pts.filter(function () { return RL() < keep; }).map(function (p) { return { x: p[0], y: p[1], d: RL() * .35, a: RL() * 6.28, r: 20 + RL() * 120 }; });
  }
  function drawLogo(t) {
    var w = el.fx.width, h = el.fx.height;
    fctx.clearRect(0, 0, w, h);
    if (t < S.reveal || t > 17.4) return;
    if (!logoPts) buildLogo();
    var k = w / intro.clientWidth, src = project(CORE) || [intro.clientWidth / 2, intro.clientHeight / 2];
    var sx = src[0] * k, sy = src[1] * k, fade = 1 - smooth(16.4, 17.3, t);
    fctx.fillStyle = "#cfeaff";
    for (var i = 0; i < logoPts.length; i++) {
      var p = logoPts[i], u = easeIO((t - S.reveal - p.d) / 1.1);
      if (u <= 0) continue;
      var swirl = (1 - u) * p.r * k, ang = p.a + (1 - u) * 2.2;
      var x = sx + (p.x - sx) * u + Math.cos(ang) * swirl, y = sy + (p.y - sy) * u + Math.sin(ang) * swirl;
      fctx.globalAlpha = Math.min(1, u * 1.6) * fade;
      fctx.fillRect(x - k, y - k, 2 * k, 2 * k);
    }
    fctx.globalAlpha = 1;
  }

  /* -- sound: composed in code, scheduled on the audio clock --------------------------- */

  var AC = null, master = null, soundOn = false, soundFrom = 0;
  function audioInit() {
    AC = new (window.AudioContext || window.webkitAudioContext)();
    var comp = AC.createDynamicsCompressor(); comp.threshold.value = -14; comp.ratio.value = 4;
    master = AC.createGain(); master.gain.value = soundOn ? .9 : 0;
    master.connect(comp).connect(AC.destination);
    // a generated hall for space
    var len = AC.sampleRate * 2.6, ir = AC.createBuffer(2, len, AC.sampleRate);
    for (var ch = 0; ch < 2; ch++) { var d = ir.getChannelData(ch); for (var i = 0; i < len; i++) d[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / len, 2.6); }
    AC.rev = AC.createConvolver(); AC.rev.buffer = ir;
    var wet = AC.createGain(); wet.gain.value = .35; AC.rev.connect(wet).connect(master);
    var nb = AC.createBuffer(1, AC.sampleRate * 2, AC.sampleRate), nd = nb.getChannelData(0);
    for (var j = 0; j < nd.length; j++) nd[j] = Math.random() * 2 - 1;
    AC.noise = nb;
  }
  function env(g, at, peak, a, d) {
    g.gain.setValueAtTime(0.0001, at); g.gain.exponentialRampToValueAtTime(peak, at + a);
    g.gain.exponentialRampToValueAtTime(0.0001, at + a + d);
  }
  function tone(type, f0, f1, at, a, d, peak, rev) {
    var o = AC.createOscillator(), g = AC.createGain();
    o.type = type; o.frequency.setValueAtTime(f0, at); if (f1 !== f0) o.frequency.exponentialRampToValueAtTime(f1, at + a + d);
    env(g, at, peak, a, d); o.connect(g); g.connect(master); if (rev) g.connect(AC.rev);
    o.start(at); o.stop(at + a + d + .05);
  }
  function noise(at, dur, type, f0, f1, q, peak, a, rev) {
    var s = AC.createBufferSource(), f = AC.createBiquadFilter(), g = AC.createGain();
    s.buffer = AC.noise; s.loop = true; f.type = type; f.Q.value = q;
    f.frequency.setValueAtTime(f0, at); f.frequency.exponentialRampToValueAtTime(f1, at + dur);
    env(g, at, peak, a, Math.max(.02, dur - a)); s.connect(f).connect(g); g.connect(master); if (rev) g.connect(AC.rev);
    s.start(at); s.stop(at + dur + .05);
  }
  // Schedule every sound whose time is still ahead; `t` is the story time now.
  function score(t) {
    var now0 = AC.currentTime, r0 = unwarp(t);
    function at(s) { return now0 + unwarp(s) - r0; }
    function ahead(s) { return s >= t - .02; }
    // the bed: a low drone that tightens through the invasion
    if (t < S.end) {
      var dr = AC.createGain(), lp = AC.createBiquadFilter(); lp.type = "lowpass"; lp.Q.value = 3;
      var start = AC.currentTime;
      lp.frequency.setValueAtTime(160, start);
      [[S.invade, 160], [S.guard, 900], [S.guard + .3, 260], [S.assemble, 300], [S.shield, 1400], [S.reveal, 500]].forEach(function (k) {
        if (ahead(k[0])) lp.frequency.linearRampToValueAtTime(k[1], at(k[0]));
      });
      dr.gain.setValueAtTime(0.0001, start); dr.gain.exponentialRampToValueAtTime(.09, start + 1.5);
      dr.gain.setValueAtTime(.09, at(16.2)); dr.gain.exponentialRampToValueAtTime(0.0001, at(18));
      [55, 55.6, 82.5].forEach(function (f) {
        var o = AC.createOscillator(); o.type = "sawtooth"; o.frequency.value = f; o.connect(lp); o.start(start); o.stop(at(18.1));
      });
      lp.connect(dr).connect(master);
    }
    // awakening: pulses, then the city opening
    [.4, 1.0, 1.55].forEach(function (s) { if (ahead(s)) tone("sine", 880, 880, at(s), .01, .5, .05, true); });
    if (ahead(1.85)) { noise(at(1.85), 1.0, "bandpass", 300, 3200, 1.2, .16, .35, true); tone("sine", 70, 32, at(1.95), .02, 1.4, .45); }
    // invasion: an alarm, a riser, digital glitches
    [2.9, 3.5, 4.1].forEach(function (s) { if (ahead(s)) { tone("triangle", 622, 622, at(s), .01, .18, .045); tone("triangle", 466, 466, at(s + .2), .01, .18, .04); } });
    if (ahead(3.0)) noise(at(3.0), 2.3, "bandpass", 200, 4200, 2, .13, 2.1);
    var GR = rng(9);
    for (var gi = 0; gi < 14; gi++) { var gs = 2.8 + GR() * 2.5; if (ahead(gs)) tone("square", 900 + GR() * 2400, 600 + GR() * 900, at(gs), .005, .05, .018); }
    // entrances: swell, impact, shimmer
    ENTER.forEach(function (e, i) {
      if (ahead(e - .45)) noise(at(e - .45), .45, "highpass", 2000, 6000, .7, .09, .42);
      if (ahead(e)) {
        tone("sine", 95 - i * 8, 30, at(e), .005, .7, .55);
        noise(at(e), .5, "lowpass", 1400, 200, .8, .3, .005, true);
        [1318.5, 1975.5, 2637].forEach(function (f, k) { tone("sine", f * (1 + i * .06), f * (1 + i * .06), at(e + .04 + k * .03), .02, 1.6, .018, true); });
      }
    });
    // assembly: a chord opening, drums gathering pace
    if (ahead(S.assemble)) {
      var pad = AC.createGain(), pl = AC.createBiquadFilter(); pl.type = "lowpass";
      pl.frequency.setValueAtTime(300, at(S.assemble)); pl.frequency.exponentialRampToValueAtTime(2600, at(S.shield));
      pad.gain.setValueAtTime(0.0001, at(S.assemble)); pad.gain.exponentialRampToValueAtTime(.07, at(S.shield - .2));
      pad.gain.exponentialRampToValueAtTime(0.0001, at(S.shield + 1.8));
      [110, 164.8, 220, 246.9, 329.6].forEach(function (f) {
        var o = AC.createOscillator(); o.type = "sawtooth"; o.frequency.value = f; o.detune.value = (Math.random() - .5) * 12;
        o.connect(pl); o.start(at(S.assemble)); o.stop(at(S.shield + 1.9));
      });
      pl.connect(pad); pad.connect(master); pad.connect(AC.rev);
    }
    [0, .6, 1.1, 1.45, 1.7, 1.85].forEach(function (d) { var s = S.assemble + d; if (ahead(s)) tone("sine", 120, 45, at(s), .005, .35, .35); });
    // activation and the shield
    if (ahead(S.shield - .7)) noise(at(S.shield - .7), .7, "highpass", 1500, 9000, .7, .12, .65);
    // the first strike: a swell into it, then a deep, slowed impact
    if (W.firstHit && ahead(W.firstHit - .1)) noise(at(W.firstHit - .1), at(W.firstHit) - at(W.firstHit - .1), "highpass", 900, 7000, .7, .14, at(W.firstHit) - at(W.firstHit - .1) - .02);
    if (W.firstHit && ahead(W.firstHit)) {
      tone("sine", 52, 20, at(W.firstHit), .006, 2.6, .85);
      noise(at(W.firstHit), 2.0, "lowpass", 2600, 70, .8, .45, .005, true);
      tone("triangle", 330, 110, at(W.firstHit), .01, 1.4, .06, true);
    }
    if (ahead(S.shield)) { tone("sine", 62, 24, at(S.shield), .005, 2.2, .7); noise(at(S.shield), 1.6, "lowpass", 3000, 120, .7, .32, .01, true); tone("sawtooth", 220, 440, at(S.shield), .3, 1.4, .03, true); }
    var hits = W.reqs.filter(function (r) { return r.hit !== null && ahead(r.hit); }).slice(0, 48);
    hits.forEach(function (r) { noise(at(r.hit), .14, "bandpass", 2400, 900, 3, .05, .004); tone("sine", 240, 80, at(r.hit), .004, .12, .05); });
    // the reveal
    if (ahead(S.reveal + .1)) noise(at(S.reveal + .1), 1.2, "bandpass", 800, 7000, 1, .07, 1.0, true);
    if (ahead(15.3)) {
      [523.25, 659.25, 783.99, 1046.5, 1318.5].forEach(function (f, k) { tone("sine", f, f, at(15.3 + k * .05), .02, 3.4, .045, true); });
      [130.8, 196, 261.6].forEach(function (f) { tone("triangle", f, f, at(15.3), .6, 3.0, .05, true); });
      tone("sine", 55, 55, at(15.3), .4, 2.6, .25);
    }
  }
  function setSound(on) {
    soundOn = on;
    el.sound.setAttribute("aria-pressed", on ? "true" : "false");
    el.sound.textContent = on ? "Sound on" : "Sound off";
    try {
      if (on && !AC) { audioInit(); score(clock()); }
      if (AC) {
        if (AC.state === "suspended") AC.resume();
        master.gain.setTargetAtTime(on ? .9 : 0, AC.currentTime, .05);
      }
    } catch (e) { /* no audio: the picture carries on */ }
  }

  /* -- the clock and the loop ----------------------------------------------------------- */

  var playing = false, still = false, startAt = 0, from = 0, raf = 0, lastDraw = 0, slow = 0, frames = 0, leaving = false, ended = false;
  var fromR = 0;
  function clock() { return still ? from : warp(fromR + (performance.now() - startAt) / 1000); }

  function frame(now) {
    raf = requestAnimationFrame(frame);
    if (now - lastDraw < 1000 / Q.fps - 2) return;
    var dt = now - lastDraw; lastDraw = now;
    // adapt once: if frames are slow, halve the frame rate and resolution
    if (frames++ > 20 && frames < 80 && dt > 26) slow++;
    if (slow > 25 && Q.fps === 60) { Q.fps = 30; Q.dpr = 1; resize(); }
    var t = clock();
    var st = draw(t);
    words(t, st);
    drawLogo(t);
    if (t > 17.6 && !still) finish();
  }
  // The title is up: stop drawing; the last frame stays on screen.
  function finish() {
    cancelAnimationFrame(raf); raf = 0; ended = true;
    fctx.clearRect(0, 0, el.fx.width, el.fx.height);
    el.end.classList.add("on");
    try { el.cta.focus({ preventScroll: true }); } catch (e) { el.cta.focus(); }
  }

  function play(t0) {
    intro.setAttribute("data-stage", "play");
    from = t0; fromR = unwarp(t0); startAt = performance.now(); ended = false; subNow = ""; lastDraw = 0;
    el.end.classList.remove("on");
    if (AC) { try { AC.close(); } catch (e) {} AC = null; }
    if (soundOn) setSound(true);
    if (!raf) raf = requestAnimationFrame(frame);
  }

  function onVisibility() {
    if (still || ended || leaving || intro.getAttribute("data-stage") !== "play") return;
    if (document.hidden) { from = clock(); cancelAnimationFrame(raf); raf = 0; if (AC) AC.suspend(); }
    else { fromR = unwarp(from); startAt = performance.now(); if (AC) AC.resume(); if (!raf) raf = requestAnimationFrame(frame); }
  }

  /* -- gate ------------------------------------------------------------------------------- */

  var gateT = 0;
  function gate() {
    var left = 5;
    el.count.textContent = left;
    gateT = setInterval(function () {
      left--; el.count.textContent = Math.max(0, left);
      if (left <= 0) begin(false);
    }, 1000);
  }
  function begin(withSound) {
    if (intro.getAttribute("data-stage") !== "gate") return;
    clearInterval(gateT);
    if (withSound) { soundOn = true; el.sound.setAttribute("aria-pressed", "true"); el.sound.textContent = "Sound on"; }
    play(0);                                  // creates the audio inside this click
  }

  /* -- handoff to the real login page ------------------------------------------------------ */

  function release() {
    cancelAnimationFrame(raf); raf = 0; clearInterval(gateT);
    if (AC) { var ac = AC; AC = null; setTimeout(function () { try { ac.close(); } catch (e) {} }, 900); }
    if (gl) {
      try {
        [BUF.grid, BUF.arcs, BUF.plat, BUF.dome, BUF.pts].forEach(function (b) { if (b) gl.deleteBuffer(b.b); });
        if (dynL) gl.deleteBuffer(dynL.b); if (dynP) gl.deleteBuffer(dynP.b);
        (BUF.guard || []).forEach(function (b) { gl.deleteBuffer(b.b); });
        ["line", "pt"].forEach(function (k) { if (P[k]) gl.deleteProgram(P[k].p); });
        var lose = gl.getExtension("WEBGL_lose_context"); if (lose) lose.loseContext();
      } catch (e) {}
      gl = null;
    }
  }

  function teardown() {
    release();
    document.removeEventListener("keydown", onKey);
    document.removeEventListener("visibilitychange", onVisibility);
    window.removeEventListener("resize", onResize);
    root.classList.remove("intro-on", "intro-lock");
    if (intro.parentNode) intro.parentNode.removeChild(intro);
    if (form) { form.removeAttribute("inert"); form.removeAttribute("aria-hidden"); }
    var user = document.getElementById("username");
    function focusUser() {
      if (!user) return;
      try { user.focus({ preventScroll: true }); } catch (e) { user.focus(); }
    }
    focusUser();
    requestAnimationFrame(focusUser);
    // "intro-revealing" stays on <html>: the login page keys its entrance
    // on it, and removing it would replay that entrance.
  }

  function close() {
    if (leaving) return;                       // one exit, however many clicks
    leaving = true;
    try { sessionStorage.setItem("prj112-intro-seen", "1"); } catch (e) {}
    var buttons = intro.querySelectorAll("button");
    for (var i = 0; i < buttons.length; i++) buttons[i].disabled = true;
    if (AC && master) master.gain.setTargetAtTime(0, AC.currentTime, .25);
    root.classList.add("intro-revealing");
    if (reduced) { requestAnimationFrame(function () { requestAnimationFrame(teardown); }); return; }
    intro.classList.add("leaving");
    var done = false;
    function fin() { if (!done) { done = true; teardown(); } }
    intro.addEventListener("transitionend", function (e) {
      if (e.target === intro && e.propertyName === "transform") fin();
    });
    setTimeout(fin, 1400);                     // never left stuck mid-fade
  }

  function skipToEnd() {
    if (intro.getAttribute("data-stage") === "gate") { clearInterval(gateT); intro.setAttribute("data-stage", "play"); }
    if (!gl) { endCardOnly(); return; }
    from = 17.6; fromR = unwarp(17.6); startAt = performance.now(); still = false;
    var st = draw(17.6); words(17.6, st); finish();
  }
  function endCardOnly() {
    intro.setAttribute("data-stage", "end");
    el.end.classList.add("on");
    try { el.cta.focus({ preventScroll: true }); } catch (e) {}
  }

  function onKey(e) {
    if (e.key === "Escape") { close(); return; }
    if (e.key === "ArrowRight" && !ended) { skipToEnd(); return; }
    if (e.key === "Enter" && ended && !(e.target && e.target.closest && e.target.closest("button"))) close();
  }
  var resizeT = 0;
  function onResize() {
    clearTimeout(resizeT);
    resizeT = setTimeout(function () {
      if (!gl) return;
      resize();
      if (ended || still) { var t = ended ? 17.6 : from; var st = draw(t); words(t, st); if (still) drawLogo(t); }
    }, 120);
  }

  /* -- start ------------------------------------------------------------------------------- */

  try {
    if (!root.classList.contains("intro-on")) {      // already seen this session
      if (intro.parentNode) intro.parentNode.removeChild(intro);
      return;
    }
    root.classList.add("intro-lock");
    if (form) { form.setAttribute("inert", ""); form.setAttribute("aria-hidden", "true"); }
    intro.querySelectorAll("[data-close]").forEach(function (b) { b.addEventListener("click", close); });
    intro.querySelector("[data-replay]").addEventListener("click", function () { if (gl) play(0); });
    intro.querySelector('[data-play="sound"]').addEventListener("click", function () { begin(true); });
    intro.querySelector('[data-play="silent"]').addEventListener("click", function () { begin(false); });
    el.sound.addEventListener("click", function () { setSound(!soundOn); });
    document.addEventListener("keydown", onKey);
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("resize", onResize);
    try { intro.focus({ preventScroll: true }); } catch (e) {}
    window.__prjIntroReady = true;

    // The title card's live line: the public health check of this very
    // server. It covers the API and its database, not the DNS proxy, and
    // says so. Any failure simply leaves the line out.
    (function live() {
      try {
        var ctl = window.AbortController ? new AbortController() : null;
        if (ctl) setTimeout(function () { ctl.abort(); }, 4000);
        fetch("/health", { credentials: "same-origin", cache: "no-store", signal: ctl ? ctl.signal : undefined })
          .then(function (r) { return r.ok ? r.json() : null; })
          .then(function (j) {
            if (!j || j.status !== "ok" || !el.live) return;
            var db = j.database && j.database.available;
            el.live.querySelector("span").textContent = "Live from this server: API online · " +
              (db ? "decision database ready" : "decision database unavailable");
            el.live.classList.toggle("warn", !db);
            el.live.hidden = false;
          })["catch"](function () { /* no line, nothing lost */ });
      } catch (e) { /* no line */ }
    })();

    if (reduced) { endCardOnly(); return; }
    var at = /[?&]intro=(\d+)/.exec(location.search);
    still = !!at && /[?&]still(?:&|$)/.test(location.search);

    function go() {
      try {
        build(); buildCamera(); initGL(); resize();
      } catch (err) {
        // No WebGL (or it failed): the title card on its own, still a way in.
        if (window.console) console.warn("PRJ112 intro: showing the title only:", err);
        gl = null; endCardOnly(); return;
      }
      if (at) { play(Math.min(+at[1] / 1000, 17.6)); if (+at[1] / 1000 >= 17.6) skipToEnd(); }
      else gate();
    }
    go();
  } catch (err) {
    // Anything unexpected: get out of the way and leave the login page intact.
    try { teardown(); } catch (e) {
      root.classList.remove("intro-on", "intro-lock");
      if (form) { form.removeAttribute("inert"); form.removeAttribute("aria-hidden"); }
    }
    if (window.console) console.warn("PRJ112 intro skipped:", err);
  }
})();
