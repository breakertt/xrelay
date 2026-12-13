"""Generate the README animation: python3 figures/xrelay-wire.py (standard library only)."""
from html import escape
from pathlib import Path


def text(x, y, value, cls="small", anchor="start"):
    return f'<text x="{x}" y="{y}" class="{cls}" text-anchor="{anchor}">{escape(value)}</text>'


def box(x, y, w, h, cls="card", r=10):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" class="{cls}"/>'


# Times are illustrative. Both directions of a control exchange use the same lane.
paths = {
    "ca": "M131 210 L244 145", "ac": "M244 145 L131 210",
    "a": "M131 210 L244 145 H326 L455 210", "ar": "M455 210 L326 145 H244 L131 210",
    "b": "M131 210 L244 278 H326 L455 210", "br": "M455 210 L326 278 H244 L131 210",
    "au": "M131 210 L244 145 H326 L455 210 H633",
    "bu": "M131 210 L244 278 H326 L455 210 H633",
    "c": "M131 210 L244 383 H326 L455 210", "cr": "M455 210 L326 383 H244 L131 210",
    "cu": "M131 210 L244 383 H326 L455 210 H633",
}
scenes = [
    ("Admit the lane", "RELAY CONTROL", "Client ↔ relay A", "Hello → Challenge → Confirm → Ready",
     "A reserves a NAT port and installs both XDP mappings.", "AUTHENTICATING", "candidate",
     [("ca", 0, .2), ("ac", .24, .45), ("ca", .49, .69), ("ac", .73, .94)]),
    ("Register at the landing", "LANDING CONTROL", "Same socket, second key", "Hello → Challenge → Confirm → Ready",
     "All three groups bind lanes to the same session S.", "REGISTERING", "registered",
     [("a", 0, .2), ("ar", .24, .45), ("a", .49, .69), ("ar", .73, .94)]),
    ("Qualify and select", "SCHEDULE 01", "Probe ↔ Pong", "1232-byte baseline",
     "Select / Selected confirms A + B. C stays warm.", "ACTIVE · A", "ACTIVE · B",
     [("a", 0, .2), ("ar", .2, .41), ("b", 0, .2), ("br", .2, .41), ("c", 0, .2), ("cr", .2, .41), ("a", .5, .72), ("ar", .74, .96)]),
    ("Rotate across two active groups", "XDP / FORWARD", "Before relay A", "After relay A",
     "A and B share the data. C stays ready for repair or failover.", "ACTIVE · A", "ACTIVE · B",
     [("au", .01, .34), ("bu", .19, .52), ("au", .42, .75), ("bu", .64, .97), ("c", .16, .49), ("cr", .53, .86)]),
    ("A stops replying. B keeps carrying data.", "HEALTH PROBES", "Three missed baseline probes on A", "B stays active. C is already qualified.",
     "A missing receipt can trigger a repair through another relay.", "A · NO REPLY", "ACTIVE · B",
     [("ca", 0, .18), ("ca", .3, .48), ("ca", .6, .78), ("bu", .72, .99)]),
    ("Promote C and keep B", "SCHEDULE 02", "Select {B, C} → Selected", "Session S · same upstream socket",
     "B and C share the traffic. The QUIC server sees the same UDP peer.", "A · OFFLINE", "ACTIVE · B",
     [("b", 0, .16), ("br", .18, .36), ("bu", .41, .68), ("cu", .55, .82), ("bu", .71, .98)]),
]
css = """
svg{--bg:#f6f7fb;--panel:#fff;--ink:#162039;--mut:#4c5b76;--line:#a4afc2;--ctl:#6052b7;--data:#087d6a;--fail:#b33e29;--wash:#e9edf8}
@media(prefers-color-scheme:dark){svg{--bg:#111827;--panel:#1d2940;--ink:#f0f3ff;--mut:#bbc7dd;--line:#647490;--ctl:#b7a5ff;--data:#64dbc4;--fail:#ff9c82;--wash:#28364e}}
text{font-family:system-ui,sans-serif;fill:var(--ink)}.mono,.eyebrow,.state,.bytes{font-family:ui-monospace,monospace}
.title{font-size:30px;font-weight:700}.head{font-size:22px;font-weight:650}.small{font-size:18px}.mono,.bytes{font-size:17px}.bytes{fill:var(--data);font-weight:700}
.eyebrow,.state{font-size:14px;letter-spacing:.07em;fill:var(--mut)}.state{font-weight:700;letter-spacing:0}
.card{fill:var(--panel);stroke:var(--line)}.wash{fill:var(--wash)}.wire,.lit{fill:none;stroke:var(--line);stroke-width:3}.wire{stroke-dasharray:5 5}.lit{stroke:var(--data);stroke-width:4}
.scene{opacity:0;animation:show 36s steps(1,end) infinite}.dot{offset-rotate:0deg;opacity:0}.ctrl{fill:var(--panel);stroke:var(--ctl);stroke-width:3}.payload{fill:var(--data)}.bad{fill:var(--fail)}
@keyframes show{0%{opacity:1}16.666667%,100%{opacity:0}}
@media(prefers-reduced-motion:reduce){.scene,.dot{animation:none!important}.scene:last-of-type{opacity:1}}
"""
parts = [box(0, 0, 760, 602, "wash", 16),
         text(24, 29, "XRELAY   /   ON THE WIRE", "eyebrow"),
         text(736, 29, "N + M   /   2 ACTIVE + 1 WARM", "eyebrow", "end")]
# Open on the packet rotation. Keep the scenes and packets on one clock.
start_offset = 19.26
for i, (title, tag, left, right, caption, a, b, moves) in enumerate(scenes):
    delay = (i * 6 - start_offset) % 36 - 36
    g = [f'<g class="scene" id="step{i+1}" style="animation-delay:{delay}s">',
         text(24, 73, title, "title"), text(736, 70, f"0{i+1} / 06", "mono", "end")]
    for j in range(6):
        g.append(f'<rect x="{24+120*j}" y="88" width="109" height="4" rx="2" fill="var(--{"ctl" if i==j else "line"})"/>')
    for route in "abc":
        active = route in ("ab" if i in (2, 3) else "b" if i == 4 else "bc" if i == 5 else "")
        g.append(f'<path class="{"lit" if active else "wire"}" d="{paths[route]}"/>')
    g.append('<path class="lit" d="M481 210H641"/>')
    for x,y,w,name,status in [(16,182,116,"Client","session S"),(236,116,100,"Relay A","XDP"),
                               (236,248,100,"Relay B","XDP"),(236,355,100,"Relay C","XDP"),(445,182,120,"Landing","session S"),(630,182,112,"QUIC","server")]:
        g.extend([box(x,y,w,56),text(x+w/2,y+24,name,"head","middle"),text(x+w/2,y+46,status,"state","middle")])
    g.extend([text(286,193,a,"state","middle"),text(286,324,b,"state","middle"),
              text(286,431,["candidate","registered","WARM · C","WARM · C","WARM · C","ACTIVE · C"][i],"state","middle"),
              text(604,261,"One upstream socket","state","middle")])
    if i>=4:
        g.append('<path d="m176 173 14 14m0-14-14 14" fill="none" stroke="var(--fail)" stroke-width="4"/>')
    g.extend(['<g transform="translate(0 113)">',box(14,338,732,139),text(30,365,tag,"eyebrow")])
    if i==3:
        for x,label,addr in [(30,left,"client:51000 → A:5443"),(388,right,"A:42001 → landing:443")]:
            g.extend([text(x,391,label,"small"),text(x,415,addr,"mono"),text(x,438,"ciphertext  9a 61 f0 …","bytes")])
    else:
        g.extend([text(30,401,left,"head"),text(30,432,right,"mono")])
    g.extend([text(30,463,caption,"small"),'</g>'])
    for j,(path,start,end) in enumerate(moves):
        data=path.endswith("u")
        k=f"f{i}_{j}"
        lo=(i+start)*100/6; hi=(i+end)*100/6
        css+=f"@keyframes {k}{{0%,{max(0,lo-.001):.5f}%{{opacity:0;offset-distance:0%}}{lo:.5f}%{{opacity:1;offset-distance:0%}}{hi:.5f}%{{opacity:1;offset-distance:100%}}{hi+.001:.5f}%,100%{{opacity:0;offset-distance:100%}}}}\n"
        number = j+1 if i==3 else 5 if i==4 else j+4
        shape=(f'<rect x="-13" y="-10" width="26" height="20" rx="4" class="payload"/>'
               f'<text y="5" text-anchor="middle" style="fill:var(--panel);font:bold 15px monospace">{number}</text>'
               if data else '<circle r="6" class="ctrl"/>')
        g.append(f'''<g class="dot" style="offset-path:path('{paths[path]}');animation:{k} 36s linear -{start_offset}s infinite">{shape}</g>''')
    g.append('</g>'); parts.extend(g)
out = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 602" role="img" aria-labelledby="t d"><title id="t">N + M relay groups: two active, one warm</title><desc id="d">In this example A and B rotate numbered datagrams while C exchanges probes. A fails; after the schedule acknowledgment, B and C share the data. The landing keeps its upstream socket. Packet labels illustrate send order and add no bytes on the wire.</desc>'
Path(__file__).with_suffix(".svg").write_text(out+"\n<style>"+css+"</style>\n"+"\n".join(parts)+"\n</svg>\n")
