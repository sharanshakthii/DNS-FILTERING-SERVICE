/* PRJ112 cinematic intro: behaviour.

   Self-contained: it calls nothing in the login script and the login script
   calls nothing here. Any failure removes the intro and leaves the login
   page exactly as it was. Every interaction in the scenes is a
   demonstration; nothing here queries or changes the real system. */
(function () {
  "use strict";
  var root = document.documentElement;
  var intro = document.getElementById("prj-intro");
  var form = document.querySelector("main.card");
  var reduced = !!(window.matchMedia &&
                   window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  var scenes = [], idx = -1, playing = !reduced, leaving = false;
  var advanceTimer = null, sceneTimers = [], fill = null, remaining = 0;

  /* -- handoff to the real login page ----------------------------------- */

  function teardown() {
    clearTimers(); clearTimeout(advanceTimer); stopOrbit(); stopLoops();
    window.removeEventListener("resize", onResize);
    root.classList.remove("intro-on", "intro-lock");
    if (intro && intro.parentNode) intro.parentNode.removeChild(intro);
    if (form) { form.removeAttribute("inert"); form.removeAttribute("aria-hidden"); }
    var user = document.getElementById("username");
    function focusUser() {
      if (!user) return;
      try { user.focus({ preventScroll: true }); } catch (e) { user.focus(); }
    }
    focusUser();
    requestAnimationFrame(focusUser);
    // "intro-revealing" stays on <html>: removing it would re-apply the
    // card's original entrance animation and make the form flicker.
  }

  function close() {
    if (leaving) return;                       // one exit, however many clicks
    leaving = true;
    try { sessionStorage.setItem("prj112-intro-seen", "1"); } catch (e) {}
    var buttons = intro.querySelectorAll("button");
    for (var i = 0; i < buttons.length; i++) buttons[i].disabled = true;
    document.removeEventListener("keydown", onKey);
    root.classList.add("intro-revealing");
    if (reduced) {                             // no slide: uncover, then remove
      requestAnimationFrame(function () { requestAnimationFrame(teardown); });
      return;
    }
    intro.classList.add("leaving");
    var done = false;
    function finish() { if (!done) { done = true; teardown(); } }
    intro.addEventListener("transitionend", function (e) {
      if (e.target === intro && e.propertyName === "transform") finish();
    });
    setTimeout(finish, 1600);                  // never left stuck mid-slide
  }

  /* -- scene sequencing --------------------------------------------------- */

  function later(fn, ms) { sceneTimers.push(setTimeout(fn, ms)); }
  function clearTimers() { sceneTimers.forEach(clearTimeout); sceneTimers = []; }

  // Per-frame loops (globe, sphere) run only while their scene is shown.
  var loops = [];
  function loop(draw) {
    var id = 0, on = true;
    function tick(now) { if (!on) return; draw(now); id = requestAnimationFrame(tick); }
    if (reduced) draw(0); else id = requestAnimationFrame(tick);
    loops.push(function () { on = false; cancelAnimationFrame(id); });
  }
  function stopLoops() { loops.forEach(function (stop) { stop(); }); loops = []; }

  function setPlaying(on) {
    playing = on && !reduced;
    var btn = intro.querySelector("[data-play]");
    btn.setAttribute("aria-label", playing ? "Pause" : "Play");
    btn.querySelector(".i-pause").style.display = playing ? "" : "none";
    btn.querySelector(".i-play").style.display = playing ? "none" : "";
    clearTimeout(advanceTimer);
    if (!fill) return;
    if (playing) {
      fill.play();
      if (remaining > 0) advanceTimer = setTimeout(next, remaining);
    } else {
      fill.pause();
      remaining = Math.max(0, fill.effect.getTiming().duration - (fill.currentTime || 0));
    }
  }

  function go(i) {
    if (i < 0 || i >= scenes.length || i === idx) return;
    clearTimers(); clearTimeout(advanceTimer);
    var prev = scenes[idx];
    if (prev) {
      prev.classList.remove("is-active"); prev.classList.add("was-active");
      later(function () { prev.classList.remove("was-active"); }, 1100);
      resetScene(prev);
    }
    idx = i;
    var sc = scenes[i];
    sc.classList.remove("was-active");
    void sc.offsetWidth;                        // restart this scene's animations
    sc.classList.add("is-active");

    var cap = intro.querySelector(".caption");
    cap.querySelector(".num").textContent = String(i + 1);
    cap.querySelector(".t").textContent = sc.getAttribute("data-title");
    cap.querySelector(".x").textContent = sc.getAttribute("data-text");
    cap.classList.remove("swap"); void cap.offsetWidth; cap.classList.add("swap");
    var hint = intro.querySelector(".hint");
    hint.querySelector(".ht").textContent = sc.getAttribute("data-hint") || "";
    hint.querySelector(".hx").textContent = sc.getAttribute("data-hint-text") || "";
    var icons = hint.querySelectorAll("[data-i]");
    for (var k = 0; k < icons.length; k++) {
      icons[k].classList.toggle("on", icons[k].getAttribute("data-i") === sc.getAttribute("data-icon"));
    }

    var segs = intro.querySelectorAll(".seg");
    for (var s = 0; s < segs.length; s++) {
      segs[s].classList.toggle("done", s < i);
      segs[s].setAttribute("aria-current", s === i ? "step" : "false");
      segs[s].querySelector("b").style.transform = s < i ? "scaleX(1)" : "scaleX(0)";
    }
    if (fill) { fill.cancel(); fill = null; }
    var dur = parseFloat(sc.getAttribute("data-dur")) * 1000;
    var bar = segs[i].querySelector("b");
    if (dur > 0 && !reduced) {
      fill = bar.animate([{ transform: "scaleX(0)" }, { transform: "scaleX(1)" }],
                         { duration: dur, easing: "linear", fill: "forwards" });
      remaining = dur;
      if (playing) advanceTimer = setTimeout(next, dur); else fill.pause();
    } else {
      bar.style.transform = "scaleX(1)";
    }

    intro.classList.toggle("final", sc.id === "s6");
    fit();
    if (sc.id === "s1") runRequest(sc, false);
    if (sc.id === "s2") { startGlobe(sc); runJourney(sc); }
    if (sc.id === "s4") { startSphere(sc); runAnalysis(sc); }
    if (sc.id === "s5") {
      if (reduced) showDecisions(sc);
      else later(function () { runDemo(["allow", "block"]); }, 1100);
    }
    if (sc.id === "s6") {
      startOrbit(sc);
      var cta = sc.querySelector("[data-primary]");
      later(function () { try { cta.focus({ preventScroll: true }); } catch (e) { cta.focus(); } }, reduced ? 0 : 1400);
    }
  }

  function next() { go(idx + 1); }
  function prev() { go(idx - 1); }

  function resetScene(sc) {
    stopLoops();
    var open = sc.querySelectorAll('[aria-expanded="true"]');
    for (var i = 0; i < open.length; i++) open[i].setAttribute("aria-expanded", "false");
    if (sc.id === "s1") resetRequest(sc);
    if (sc.id === "s2") resetJourney(sc);
    if (sc.id === "s4") resetAnalysis(sc);
    if (sc.id === "s5") { demoGen++; traceGen++; tracing = false; resetDecision(sc); }
    if (sc.id === "s6") stopOrbit();
  }

  /* -- artboard fitting --------------------------------------------------- */
  // Scenes 1-5 are composed on a fixed artboard (landscape 1280 x 600, or
  // portrait 600 x 880 on phones) and scaled to the space under the heading.

  function fit() {
    var stage = intro.querySelector(".stage"), cap = intro.querySelector(".caption");
    var W = stage.clientWidth, H = stage.clientHeight;
    if (!W || !H) return;
    var tall = W / H < .9;
    intro.classList.toggle("tall", tall);
    var aw = tall ? 600 : 1280, ah = tall ? 880 : 600;
    var room = cap.offsetHeight + (tall ? 10 : 14);
    var pad = W < 700 ? 10 : 24;
    var s = Math.min((W - 2 * pad) / aw, (H - room) / ah);
    stage.style.setProperty("--s", Math.max(.2, s).toFixed(4));
    stage.style.setProperty("--cap", room + "px");
    sizeCanvases(s);
  }

  var resizePending = false;
  function onResize() {
    if (resizePending) return;
    resizePending = true;
    requestAnimationFrame(function () { resizePending = false; fit(); });
  }

  function sizeCanvases(s) {
    var dpr = Math.min(2, window.devicePixelRatio || 1);
    var cs = intro.querySelectorAll("canvas");
    for (var i = 0; i < cs.length; i++) {
      var css = cs[i].offsetWidth || parseFloat(cs[i].getAttribute("width"));
      var px = Math.max(160, Math.min(1400, Math.round(css * s * dpr)));
      if (cs[i].width !== px) { cs[i].width = px; cs[i].height = px; }
    }
  }

  /* -- the team members' actions ------------------------------------------- */
  // The figures are single illustrations, so their actions are whole-body
  // moves (typing, tapping, cheering, pointing, a startled jump).

  var ACTS = {
    type:   { k: [{ transform: "translateY(0)" }, { transform: "translateY(3px)" }],
              o: { duration: 150, iterations: 10, direction: "alternate", easing: "ease-in-out" } },
    tap:    { k: [{ transform: "none" }, { transform: "translate(12px, 5px) rotate(-2.5deg)", offset: .4 }, { transform: "none" }],
              o: { duration: 700, easing: "cubic-bezier(.3,0,.2,1)" } },
    cheer:  { k: [{ transform: "none" }, { transform: "translateY(-18px) rotate(1.5deg)", offset: .32 }, { transform: "translateY(0)", offset: .6 },
                  { transform: "translateY(-7px)", offset: .78 }, { transform: "none" }],
              o: { duration: 950, easing: "ease-out" } },
    point:  { k: [{ transform: "none" }, { transform: "translate(-16px, 3px) rotate(-3deg)", offset: .45 }, { transform: "none" }],
              o: { duration: 850, easing: "cubic-bezier(.3,0,.2,1)" } },
    shock:  { k: [{ transform: "none" }, { transform: "translateY(-26px) scale(1.03)", offset: .28 }, { transform: "translate(-5px, 0)", offset: .52 },
                  { transform: "translate(5px, 0)", offset: .66 }, { transform: "translate(-3px, 0)", offset: .8 }, { transform: "none" }],
              o: { duration: 1000, easing: "ease-out" } },
    recoil: { k: [{ transform: "none" }, { transform: "translate(-26px, 6px) rotate(-5deg)", offset: .3 }, { transform: "translate(-20px, 4px) rotate(-4deg)", offset: .6 },
                  { transform: "none" }],
              o: { duration: 1100, easing: "ease-out" } }
  };
  function act(el, name) {
    if (reduced || !el || !el.animate) return;
    el.style.transformOrigin = "50% 85%";
    el.animate(ACTS[name].k, ACTS[name].o);
  }
  function burst(el, from, to, ms) {
    if (reduced || !el) return;
    el.animate([{ transform: "scale(" + from + ")", opacity: 1 }, { transform: "scale(" + to + ")", opacity: 0 }],
               { duration: ms || 700, easing: "cubic-bezier(.16,1,.3,1)" });
  }

  /* -- scene 1: a click becomes a DNS request ------------------------------- */

  function resetRequest(sc) {
    var pill = sc.querySelector(".reqpill");
    pill.getAnimations().forEach(function (a) { a.cancel(); });
    pill.classList.remove("on"); pill.style.opacity = "";
    sc.querySelector(".launch").classList.remove("on");
    var b = sc.querySelector(".bolts"); b.classList.remove("on"); b.style.opacity = "";
  }

  function runRequest(sc, replay) {
    var boy = sc.querySelector(".boy"), pill = sc.querySelector(".reqpill");
    if (reduced) { pill.style.opacity = "1"; sc.querySelector(".bolts").style.opacity = ".9"; return; }
    var t = replay ? -2000 : 0;
    if (!replay) later(function () { act(boy, "type"); }, 700);
    later(function () {
      act(boy, "tap");
      burst(sc.querySelector(".ripple"), .3, 1.7, 750);
      sc.querySelector(".t-globe").animate([{ transform: "none" }, { transform: "scale(.92)", offset: .35 }, { transform: "none" }],
                                           { duration: 520, easing: "ease-out" });
      sc.querySelector(".bolts").classList.add("on");
      sc.querySelector(".urlbar .go").animate([{ transform: "none" }, { transform: "scale(1.12)", offset: .4 }, { transform: "none" }],
                                              { duration: 520 });
    }, 2200 + t);
    later(function () {
      sc.querySelector(".launch").classList.add("on");
      pill.classList.add("on");
      pill.animate([{ opacity: 0, transform: "translate(-200px, 26px) scale(.55)" }, { opacity: 1, transform: "none" }],
                   { duration: 850, easing: "cubic-bezier(.16,1,.3,1)", fill: "forwards" });
    }, 3000 + t);
    later(function () { act(boy, "cheer"); }, 3500 + t);
  }

  /* -- scene 2: the globe and the request's journey -------------------------- */

  // Rough continent outlines as [longitude, latitude] pairs, enough for a
  // dot-matrix globe.
  var LAND = [
    [[-168,66],[-140,70],[-95,72],[-80,63],[-62,55],[-52,47],[-66,44],[-75,35],[-81,25],[-90,29],[-97,26],[-97,18],[-87,15],[-83,9],[-78,8],[-90,14],[-105,20],[-112,30],[-118,34],[-124,40],[-124,48],[-135,58],[-152,59],[-165,60]],
    [[-55,60],[-42,60],[-20,70],[-20,80],[-60,82],[-70,77],[-55,70]],
    [[-80,8],[-62,10],[-50,0],[-35,-6],[-40,-22],[-48,-26],[-58,-38],[-65,-55],[-74,-50],[-72,-30],[-70,-18],[-81,-5]],
    [[-10,36],[-9,44],[-2,48],[-5,54],[5,58],[10,63],[20,70],[30,71],[40,66],[40,45],[28,41],[20,40],[12,44],[8,44],[3,42]],
    [[-6,50],[2,51],[0,54],[-3,58],[-6,57]],
    [[-17,21],[-10,33],[10,37],[32,31],[43,12],[51,12],[40,-5],[40,-15],[33,-26],[20,-35],[12,-18],[9,4],[-8,4],[-17,14]],
    [[35,30],[43,13],[52,16],[57,22],[50,30]],
    [[40,45],[40,66],[60,70],[80,73],[105,78],[140,72],[170,68],[180,66],[160,60],[140,52],[130,42],[122,40],[120,30],[110,20],[105,10],[100,13],[98,8],[92,22],[80,8],[77,8],[72,21],[60,25],[52,27],[50,30],[36,36]],
    [[95,5],[105,-6],[120,-9],[135,-5],[140,-8],[130,0],[118,5],[110,2],[100,3]],
    [[130,31],[135,34],[140,36],[142,43],[141,45],[139,40],[133,34]],
    [[113,-22],[122,-17],[131,-12],[137,-12],[142,-11],[146,-19],[153,-26],[150,-37],[141,-38],[131,-31],[115,-34],[114,-26]],
    [[44,-25],[47,-25],[50,-15],[49,-12],[44,-17]]
  ];
  var LINKS = [[[-74,40],[-0.1,51.5]], [[-0.1,51.5],[77,28]], [[77,28],[139,35]], [[-122,37],[139,35]],
               [[-46,-23],[18,-34]], [[2,48],[31,30]], [[103,1],[151,-34]], [[-74,40],[-46,-23]]];
  var globePts = null;

  function inPoly(x, y, poly) {
    var inside = false;
    for (var i = 0, j = poly.length - 1; i < poly.length; j = i++) {
      var xi = poly[i][0], yi = poly[i][1], xj = poly[j][0], yj = poly[j][1];
      if ((yi > y) !== (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi) inside = !inside;
    }
    return inside;
  }

  function buildGlobe() {
    var pts = [], seed = 7;
    for (var lat = -78; lat <= 80; lat += 2.4) {
      var step = 2.4 / Math.max(.2, Math.cos(lat * Math.PI / 180));
      for (var lon = -180; lon < 180; lon += step) {
        for (var p = 0; p < LAND.length; p++) {
          if (inPoly(lon, lat, LAND[p])) {
            seed = (seed * 9301 + 49297) % 233280;
            pts.push([lat * Math.PI / 180, lon * Math.PI / 180, seed / 233280 < .14]);
            break;
          }
        }
      }
    }
    return pts;
  }

  function startGlobe(sc) {
    var cv = sc.querySelector(".globe"), ctx = cv.getContext && cv.getContext("2d");
    if (!ctx) return;
    if (!globePts) globePts = buildGlobe();
    var TILT = .38, ct = Math.cos(TILT), st = Math.sin(TILT), t0 = performance.now();
    function project(lat, lon, rot, lift) {
      var l = lon + rot, x = Math.cos(lat) * Math.sin(l), z = Math.cos(lat) * Math.cos(l), y = Math.sin(lat);
      return { x: x * lift, y: (y * ct - z * st) * lift, z: (y * st + z * ct) };
    }
    loop(function (now) {
      var S = cv.width, r = S * .45, c = S / 2, sec = reduced ? 0 : (now - t0) / 1000, rot = -1.2 + sec * .12;
      ctx.clearRect(0, 0, S, S);
      var g = ctx.createRadialGradient(c - r * .35, c - r * .4, r * .1, c, c, r);
      g.addColorStop(0, "#1d4ed8"); g.addColorStop(.55, "#0b2a6b"); g.addColorStop(1, "#030b24");
      ctx.fillStyle = g; ctx.beginPath(); ctx.arc(c, c, r, 0, Math.PI * 2); ctx.fill();
      var d = S / 600;
      for (var i = 0; i < globePts.length; i++) {
        var p = globePts[i], q = project(p[0], p[1], rot, 1);
        if (q.z <= 0) continue;
        var size = (1.3 + 1.9 * q.z) * d;
        ctx.globalAlpha = .3 + .7 * q.z;
        ctx.fillStyle = p[2] ? "#fbbf24" : "#7dd3fc";
        ctx.fillRect(c + q.x * r - size / 2, c - q.y * r - size / 2, size, size);
      }
      // Network links: lifted great-circle arcs with a pulse travelling along.
      ctx.lineWidth = 1.6 * d;
      for (var k = 0; k < LINKS.length; k++) {
        var a = LINKS[k][0], b = LINKS[k][1], pts = [], vis = 0;
        for (var s = 0; s <= 24; s++) {
          var f = s / 24, lat = (a[1] + (b[1] - a[1]) * f) * Math.PI / 180, lon = (a[0] + (b[0] - a[0]) * f) * Math.PI / 180;
          var q2 = project(lat, lon, rot, 1 + .16 * Math.sin(Math.PI * f));
          pts.push(q2); if (q2.z > 0) vis++;
        }
        if (vis < 20) continue;
        ctx.globalAlpha = .75; ctx.strokeStyle = "#22d3ee"; ctx.beginPath();
        for (var m = 0; m < pts.length; m++) {
          var X = c + pts[m].x * r, Y = c - pts[m].y * r;
          if (m) ctx.lineTo(X, Y); else ctx.moveTo(X, Y);
        }
        ctx.stroke();
        var ph = pts[Math.floor(((sec * .5 + k * .37) % 1) * 24)];
        ctx.globalAlpha = 1; ctx.fillStyle = "#e0f7ff";
        ctx.beginPath(); ctx.arc(c + ph.x * r, c - ph.y * r, 3.2 * d, 0, Math.PI * 2); ctx.fill();
      }
      ctx.globalAlpha = 1; ctx.strokeStyle = "rgba(125, 211, 252, .55)"; ctx.lineWidth = 2 * d;
      ctx.beginPath(); ctx.arc(c, c, r, 0, Math.PI * 2); ctx.stroke();
    });
  }

  function resetJourney(sc) {
    var pkt = sc.querySelector(".pkt2");
    if (pkt) pkt.setAttribute("opacity", "0");
    sc.classList.remove("journey");
    sc.querySelector(".r-dst").classList.remove("lit");
  }

  function runJourney(sc) {
    var pkt = sc.querySelector(".pkt2"), motion = sc.querySelector("#pi-pkt-motion");
    if (reduced || typeof motion.beginElement !== "function") {
      var route = sc.querySelector("#pi-route-a"), end = route.getPointAtLength(route.getTotalLength());
      pkt.setAttribute("transform", "translate(" + end.x + " " + (end.y + 50) + ")");
      pkt.setAttribute("opacity", "1");
      sc.classList.add("journey"); sc.querySelector(".r-dst").classList.add("lit");
      return;
    }
    later(function () { pkt.setAttribute("opacity", "1"); motion.beginElement(); }, 1300);
    later(function () {
      pkt.setAttribute("opacity", "0");
      sc.querySelector(".emblem").animate([{ transform: "none" }, { transform: "scale(1.25)", offset: .35 }, { transform: "none" }],
                                          { duration: 650, easing: "ease-out" });
      sc.classList.add("journey");
    }, 3700);
    later(function () { sc.querySelector(".r-dst").classList.add("lit"); }, 4900);
  }

  /* -- scene 4: the signals light up and the risk swings to HIGH ------------- */

  function startSphere(sc) {
    var cv = sc.querySelector(".sphere"), ctx = cv.getContext && cv.getContext("2d");
    if (!ctx || !cv.offsetWidth) return;                 // hidden on phones
    var N = 72, pts = [], links = [], t0 = performance.now();
    for (var i = 0; i < N; i++) {
      var y = 1 - (i + .5) * 2 / N, rr = Math.sqrt(1 - y * y), th = i * 2.39996;
      pts.push([Math.cos(th) * rr, y, Math.sin(th) * rr]);
    }
    for (var a = 0; a < N; a++) {
      var near = pts.map(function (p, b) {
        var dx = p[0] - pts[a][0], dy = p[1] - pts[a][1], dz = p[2] - pts[a][2];
        return [dx * dx + dy * dy + dz * dz, b];
      }).sort(function (u, v) { return u[0] - v[0]; });
      for (var n = 1; n <= 3; n++) if (near[n][1] > a) links.push([a, near[n][1]]);
    }
    loop(function (now) {
      var S = cv.width, r = S * .4, c = S / 2, rot = reduced ? .6 : (now - t0) / 1000 * .35;
      var cr = Math.cos(rot), sr = Math.sin(rot), P = [];
      for (var i = 0; i < N; i++) {
        var p = pts[i], x = p[0] * cr + p[2] * sr, z = -p[0] * sr + p[2] * cr;
        P.push([c + x * r, c - p[1] * r, (z + 1) / 2]);
      }
      ctx.clearRect(0, 0, S, S);
      var d = S / 380;
      ctx.lineWidth = 1.2 * d; ctx.strokeStyle = "#38bdf8";
      for (var k = 0; k < links.length; k++) {
        var A = P[links[k][0]], B = P[links[k][1]];
        ctx.globalAlpha = .12 + .55 * (A[2] + B[2]) / 2;
        ctx.beginPath(); ctx.moveTo(A[0], A[1]); ctx.lineTo(B[0], B[1]); ctx.stroke();
      }
      ctx.fillStyle = "#e0f7ff";
      for (var m = 0; m < N; m++) {
        ctx.globalAlpha = .25 + .75 * P[m][2];
        ctx.beginPath(); ctx.arc(P[m][0], P[m][1], (1.4 + 2.4 * P[m][2]) * d, 0, Math.PI * 2); ctx.fill();
      }
      ctx.globalAlpha = 1;
    });
  }

  function resetAnalysis(sc) {
    var rows = sc.querySelectorAll(".row");
    for (var i = 0; i < rows.length; i++) rows[i].classList.remove("lit", "scan");
    sc.querySelector(".risk").classList.remove("high");
  }

  function runAnalysis(sc) {
    var rows = sc.querySelectorAll(".row"), boy = sc.querySelector(".boy"), risk = sc.querySelector(".risk");
    if (reduced) {
      for (var r = 0; r < rows.length; r++) rows[r].classList.add("lit");
      risk.classList.add("high");
      return;
    }
    Array.prototype.forEach.call(rows, function (row, i) {
      later(function () {
        if (i) rows[i - 1].classList.remove("scan");
        row.classList.add("scan", "lit");
        if (i === 0 || i === 3) act(boy, "point");
      }, 1000 + i * 560);
    });
    later(function () {
      rows[rows.length - 1].classList.remove("scan");
      risk.classList.add("high");
    }, 1000 + rows.length * 560);
    later(function () {
      act(boy, "shock");
      sc.querySelector(".warn").animate([{ transform: "none" }, { transform: "scale(1.06)", offset: .3 }, { transform: "none" }],
                                        { duration: 600, easing: "ease-out" });
    }, 1000 + rows.length * 560 + 1250);
  }

  /* -- scene 5: trace a demonstration request -------------------------------- */

  var tracing = false;
  // Generation counters: a newer trace or demo run makes every callback of
  // an older one a no-op, so a cancelled trace can never disturb a new one.
  var traceGen = 0, demoGen = 0;

  // Journeys in artboard pixels: start, held at the shield, then the end.
  var ROUTES = {
    land: { allow: [[300, 560], [560, 336], [1132, 112]], block: [[330, 196], [522, 238], [452, 238]] },
    tall: { allow: [[120, 860], [300, 470], [462, 110]], block: [[230, 120], [300, 300], [240, 250]] }
  };

  function resetDecision(sc, keep) {
    sc.querySelector(".decide").classList.remove("evaluating");
    if (!keep) {
      var vps = sc.querySelectorAll(".vp");
      for (var i = 0; i < vps.length; i++) vps[i].classList.remove("lit");
      sc.querySelector(".browser5").classList.remove("loaded");
    }
    var m = sc.querySelector(".mover");
    m.getAnimations().forEach(function (a) { a.cancel(); });
    m.style.opacity = "0";
  }

  function showDecisions(sc) {
    var vps = sc.querySelectorAll(".vp");
    for (var i = 0; i < vps.length; i++) vps[i].classList.add("lit");
    sc.querySelector(".browser5").classList.add("loaded");
    sc.querySelector(".sr-status").textContent = "safe-site.example allowed; malware.example blocked.";
  }

  function trace(verdict, keep) {
    var sc = scenes[idx];
    if (!sc || sc.id !== "s5" || tracing) return Promise.resolve();
    var my = ++traceGen;
    resetDecision(sc, keep);
    tracing = true;
    function live() { if (my !== traceGen) throw new Error("superseded"); }
    var d = sc.querySelector(".decide");
    var btn = sc.querySelector('.vp[data-verdict="' + verdict + '"]');
    var mover = sc.querySelector(".mover"), status = sc.querySelector(".sr-status");
    var path = ROUTES[intro.classList.contains("tall") ? "tall" : "land"][verdict];
    mover.textContent = btn.getAttribute("data-name");
    mover.className = "mover " + (verdict === "block" ? "bad" : "ok");
    var w = mover.offsetWidth / 2, h = mover.offsetHeight / 2;
    function at(p, scale) { return "translate(" + (p[0] - w) + "px," + (p[1] - h) + "px) scale(" + (scale || 1) + ")"; }
    function done() {
      btn.classList.add("lit");
      if (verdict === "allow") sc.querySelector(".browser5").classList.add("loaded");
      status.textContent = btn.getAttribute("data-name") + (verdict === "allow" ? " allowed." : " blocked.");
      tracing = false;
    }
    if (reduced) { done(); return Promise.resolve(); }
    return mover.animate([
      { transform: at(path[0], .85), opacity: 0 },
      { transform: at(path[0]), opacity: 1, offset: .15 },
      { transform: at(path[1], .9), opacity: 1 }
    ], { duration: 1100, easing: "cubic-bezier(.65,0,.35,1)", fill: "forwards" }).finished
      .then(function () {
        live();
        d.classList.add("evaluating");
        sc.querySelector(".core5 .body").animate([{ transform: "none" }, { transform: "scale(1.05)", offset: .3 }, { transform: "none" }],
                                                 { duration: 600, easing: "ease-out" });
        return new Promise(function (r) { later(r, 700); });
      })
      .then(function () {
        live();
        d.classList.remove("evaluating");
        var k = verdict === "block"
          ? [{ transform: at(path[1], .9), opacity: 1 }, { transform: at(path[2], .9), opacity: 1, offset: .5 }, { transform: at(path[2], .8), opacity: 0 }]
          : [{ transform: at(path[1], .9), opacity: 1 }, { transform: at(path[2], .9), opacity: 1, offset: .85 }, { transform: at(path[2], .8), opacity: 0 }];
        if (verdict === "block") act(sc.querySelector(".hacker"), "recoil");
        return mover.animate(k, { duration: verdict === "block" ? 800 : 1200, easing: "cubic-bezier(.16,1,.3,1)", fill: "forwards" }).finished;
      })
      .then(function () { live(); done(); })
      .catch(function () { if (my === traceGen) tracing = false; });
  }

  function runDemo(list) {
    var i = 0, mine = ++demoGen;
    function step() {
      if (mine !== demoGen) return;               // stopped by a manual trace
      if (i >= list.length || !scenes[idx] || scenes[idx].id !== "s5") return;
      trace(list[i++], true).then(function () { later(step, 700); });   // results accumulate
    }
    step();
  }

  /* -- scene 6: names orbit the shield and are judged in front of it ------- */

  var orbitRaf = 0, orbitResize = null;
  var TURN = Math.PI * 2, LAP_MS = 20000, FRONT = Math.PI / 2;

  function stopOrbit() {
    if (orbitRaf) cancelAnimationFrame(orbitRaf);
    orbitRaf = 0;
    if (orbitResize) { window.removeEventListener("resize", orbitResize); orbitResize = null; }
  }

  function startOrbit(sc) {
    stopOrbit();
    var box = sc.querySelector(".orbit"), track = box.querySelector(".track");
    var chips = Array.prototype.slice.call(box.querySelectorAll(".oc"))
                     .filter(function (c) { return c.offsetWidth > 0; });   // phones hide some
    var pings = box.querySelectorAll(".ping"), body = box.querySelector(".shield .body");
    var n = chips.length, nextPing = 0, t0 = performance.now(), W = 0, H = 0, rx = 0, ry = 0;
    var size = chips.map(function (c) { c.classList.remove("judged"); return [c.offsetWidth, c.offsetHeight]; });
    var widest = Math.max.apply(null, size.map(function (s) { return s[0]; }));
    var phase = chips.map(function () { return -1; });

    function measure() {
      W = box.clientWidth; H = box.clientHeight;
      rx = Math.max(40, Math.min(W * .46, W / 2 - widest / 2 - 4));
      ry = H * .3;
      track.style.left = track.style.right = (W / 2 - rx) + "px";
      track.style.height = (2 * ry) + "px";
    }

    function judge(chip) {
      var bad = chip.classList.contains("bad");
      chip.classList.add("judged");
      var p = pings[nextPing++ % pings.length];
      p.className = "ping " + (bad ? "bad" : "ok");
      p.animate([{ transform: "scale(.55)", opacity: .95 }, { transform: "scale(1.45)", opacity: 0 }],
                { duration: 1200, easing: "cubic-bezier(.16,1,.3,1)" });
      if (body) body.animate([{ transform: "scale(1)" }, { transform: "scale(1.035)" }, { transform: "scale(1)" }],
                             { duration: 520, easing: "ease-out" });
    }

    function frame(now) {
      var ms = reduced ? 3200 : now - t0;
      var fade = reduced ? 1 : Math.min(1, Math.max(0, (ms - 350) / 1100));
      for (var i = 0; i < n; i++) {
        var a = FRONT - .45 + (ms / LAP_MS) * TURN + i * TURN / n;
        var sin = Math.sin(a), depth = (sin + 1) / 2;
        var x = Math.cos(a) * rx, y = sin * ry;
        var c = chips[i], w = size[i][0], h = size[i][1];
        c.style.transform = "translate(" + (x - w / 2).toFixed(1) + "px," + (y - h / 2).toFixed(1) + "px) scale(" +
                            (.7 + .3 * depth).toFixed(3) + ")";
        c.style.opacity = (fade * (.25 + .75 * depth)).toFixed(3);
        c.classList.toggle("front", sin > 0);
        // Judged as it crosses the front of the shield; cleared again behind it.
        var p = ((a % TURN) + TURN) % TURN;
        if (!reduced && phase[i] >= 0) {
          if (phase[i] < FRONT && p >= FRONT && fade > .5) judge(c);
          if (phase[i] < FRONT * 3 && p >= FRONT * 3) c.classList.remove("judged");
        }
        phase[i] = p;
      }
      if (!reduced) orbitRaf = requestAnimationFrame(frame);
    }

    measure();
    orbitResize = measure;
    window.addEventListener("resize", measure);
    if (reduced) { frame(0); chips.forEach(function (c) { c.classList.add("judged"); }); }
    else orbitRaf = requestAnimationFrame(frame);
  }

  /* -- ambient field and parallax ----------------------------------------- */

  function buildField() {
    if (reduced) return;
    var field = intro.querySelector(".field"), html = "";
    for (var i = 0; i < 22; i++) {
      html += '<span class="dot" style="left:' + (Math.random() * 100).toFixed(1) + "%;top:" +
              (35 + Math.random() * 65).toFixed(1) + "%;animation-duration:" + (8 + Math.random() * 9).toFixed(1) +
              "s;animation-delay:" + (-Math.random() * 14).toFixed(1) + 's"></span>';
    }
    field.innerHTML = html;
  }

  /* -- input -------------------------------------------------------------- */

  function onKey(e) {
    if (e.key === "Escape") { close(); return; }
    if (e.key === "ArrowRight") { setPlaying(false); next(); }
    else if (e.key === "ArrowLeft") { setPlaying(false); prev(); }
    else if (e.key === " " && !(e.target && e.target.closest && e.target.closest("button"))) {
      e.preventDefault(); setPlaying(!playing);
    }
  }

  function wire() {
    var closers = intro.querySelectorAll("[data-close]");
    for (var i = 0; i < closers.length; i++) closers[i].addEventListener("click", close);
    intro.querySelector("[data-next]").addEventListener("click", function () { setPlaying(false); next(); });
    intro.querySelector("[data-prev]").addEventListener("click", function () { setPlaying(false); prev(); });
    intro.querySelector("[data-play]").addEventListener("click", function () {
      if (!playing && idx === scenes.length - 1) return;   // the last scene holds
      setPlaying(!playing);
    });
    var segBox = intro.querySelector(".segs");
    scenes.forEach(function (sc, n) {
      var b = document.createElement("button");
      b.type = "button"; b.className = "seg";
      b.setAttribute("aria-label", "Scene " + (n + 1) + ": " + sc.getAttribute("data-title"));
      b.innerHTML = "<i><b></b></i>";
      b.addEventListener("click", function () { setPlaying(false); go(n); });
      segBox.appendChild(b);
    });
    // Inspectable cards and evidence rows: one open at a time per scene.
    intro.addEventListener("click", function (e) {
      var t = e.target.closest && e.target.closest("[data-tip]");
      if (!t) return;
      setPlaying(false);
      var open = t.getAttribute("aria-expanded") === "true";
      var siblings = t.closest(".sc").querySelectorAll("[data-tip]");
      for (var k = 0; k < siblings.length; k++) siblings[k].setAttribute("aria-expanded", "false");
      t.setAttribute("aria-expanded", open ? "false" : "true");
    });
    // Replays: click the website tile again, or the globe.
    intro.querySelector("#s1 [data-replay]").addEventListener("click", function () {
      var sc = scenes[idx];
      if (!sc || sc.id !== "s1") return;
      setPlaying(false); clearTimers(); resetRequest(sc); runRequest(sc, true);
    });
    intro.querySelector("#s2 [data-replay]").addEventListener("click", function () {
      var sc = scenes[idx];
      if (!sc || sc.id !== "s2") return;
      setPlaying(false); clearTimers(); resetJourney(sc); runJourney(sc);
    });
    var reqs = intro.querySelectorAll(".req[data-verdict]");
    for (var r = 0; r < reqs.length; r++) {
      reqs[r].addEventListener("click", function () {
        setPlaying(false); clearTimers();
        demoGen++; traceGen++; tracing = false;   // stop the auto demo and any trace
        trace(this.getAttribute("data-verdict"));
      });
    }
    document.addEventListener("keydown", onKey);
    window.addEventListener("resize", onResize);
  }

  try {
    if (!intro || !root.classList.contains("intro-on")) { teardown(); return; }
    root.classList.add("intro-lock");
    if (form) { form.setAttribute("inert", ""); form.setAttribute("aria-hidden", "true"); }
    scenes = Array.prototype.slice.call(intro.querySelectorAll(".sc"));
    buildField();
    wire();
    setPlaying(playing);
    go(0);
    var skip = intro.querySelector(".skip");
    try { skip.focus({ preventScroll: true }); } catch (e) { skip.focus(); }
    window.__prjIntroReady = true;
  } catch (err) {
    teardown();
  }
})();
