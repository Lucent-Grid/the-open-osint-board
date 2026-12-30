"""Eyes on the ground: public traffic cameras, straight from the road agencies.

Every source is an official, free feed. One that fails keeps its last known
cameras and never affects the others. The camera lists are small and rarely
change, so they are fetched twice a day; pictures are fetched when somebody
looks at one, and only from the hosts named for that source.
"""
import gzip, html, json, logging, re, threading, time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

import requests
from flask import Blueprint, Response, g, jsonify, request

log = logging.getLogger(__name__)
bp = Blueprint("cameras", __name__, url_prefix="/api/cameras")
REFRESH_HOURS, MAX_LIST, MAX_IMAGE = 12, 40_000_000, 8_000_000
UA = {"User-Agent": "TOOB (+https://github.com/Lucent-Grid/the-open-osint-board)", "Accept": "*/*"}

# ── Helpers ───────────────────────────────────────────────────────────────────
def text(v):
    v = re.sub(r"<[^>]*>", " ", html.unescape(str(v or ""))).replace("<", "").replace(">", "")
    v = re.sub(r"\s+", " ", v).strip()
    return "" if v.lower() in ("n/a", "none", "null", "unknown", "[not provided]") else v[:160]

def safe(url, hosts):
    """The address over https if it belongs to one of the source's own hosts, else ''."""
    url = str(url or "").strip()
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError:
        return ""
    host = (p.hostname or "").lower()
    if p.scheme not in ("http", "https") or p.username or port not in (None, 80, 443) or re.search(r"[\\\x00-\x1f]", url):
        return ""
    if not any(host == h or host.endswith("." + h) for h in hosts):
        return ""
    return f"https://{host}{quote(p.path or '/', safe='/%@&!$()*+,;=:-_.~')}" + (f"?{p.query}" if p.query else "")

def cam(raw_id, lat, lon, name, images=(), hls="", clip="", facing="", place=""):
    """One camera, or None when it has no position or nothing to show."""
    try:
        lat, lon = round(float(lat), 5), round(float(lon), 5)
    except (TypeError, ValueError):
        return None
    images = list(dict.fromkeys(i for i in images if i))[:12]
    if not (lat and lon and -90 <= lat <= 90 and -180 <= lon <= 180 and (images or hls or clip)):
        return None
    return {"id": re.sub(r"[^A-Za-z0-9_.-]+", "-", str(raw_id)).strip("-")[:80], "lat": lat, "lon": lon, "name": text(name) or "Camera",
            "images": images, "hls": hls, "clip": clip, "facing": FACING.get(str(facing or "").strip().lower(), ""), "place": place}

FACING = {k: v for v, ks in {"north": "n nb north northbound", "south": "s sb south southbound", "east": "e eb east eastbound", "west": "w wb west westbound"}.items() for k in ks.split()}

def download(url, **kw):
    with requests.get(url, headers={**UA, **kw.pop("headers", {})}, timeout=(10, 60), stream=True, **kw) as r:
        r.raise_for_status()
        body = b""
        for part in r.iter_content(65536):
            body += part
            if len(body) > MAX_LIST:
                raise ValueError("The list is too large")
    return body

def features(url):
    """Every feature of an ArcGIS layer, page by page: (properties, lat, lon)."""
    out, seen = [], 0
    for _ in range(40):
        d = json.loads(download(url + "/query", params={"where": "1=1", "outFields": "*", "outSR": 4326, "f": "geojson", "resultOffset": seen, "resultRecordCount": 1000}))
        if "error" in d:
            raise ValueError(str(d["error"].get("message", "The map server refused"))[:120])
        page = d.get("features") or []
        out += page
        seen += len(page)
        if not page or not (d.get("exceededTransferLimit") or (d.get("properties") or {}).get("exceededTransferLimit")):
            break
    return points(out)

def points(fs):
    for f in fs:
        c = (f.get("geometry") or {}).get("coordinates") or []
        if len(c) >= 2:
            yield f.get("properties") or {}, c[1], c[0]

def by_site(cams):
    """Views at exactly the same spot become one camera with several pictures."""
    sites = {}
    for c in filter(None, cams):
        s = sites.setdefault((c["lat"], c["lon"]), c)
        if s is not c:
            s["images"] = list(dict.fromkeys(s["images"] + c["images"]))[:12]
            s["hls"] = s["hls"] or c["hls"]
    return list(sites.values())

def listing(url, **kw):
    return json.loads(download(url, **kw))

# ── Sources without a key ─────────────────────────────────────────────────────
def caltrans(h):
    def district(d):
        return listing(f"https://cwwp2.dot.ca.gov/data/d{d}/cctv/cctvStatusD{d:02d}.json").get("data", [])
    out, failed = [], 0
    for d in range(1, 13):
        try:
            rows = district(d)
        except Exception as e:                      # one district down is not all of California
            failed += 1
            log.warning(f"[cameras] California district {d}: {type(e).__name__}")
            continue
        for r in rows:
            c = r.get("cctv") or {}
            loc, img = c.get("location") or {}, c.get("imageData") or {}
            if str(c.get("inService", "true")).lower() == "true":
                out.append(cam(f"{d}-{c.get('index')}", loc.get("latitude"), loc.get("longitude"), re.sub(r"^\s*\d+\s*-\s*", "", loc.get("locationName") or ""),
                               [safe((img.get("static") or {}).get("currentImageURL"), h)], safe(img.get("streamingVideoURL"), h), facing=loc.get("direction")))
    if failed == 12:
        raise ConnectionError("No district answered")
    return out

def nyc(h):
    return [cam(c["id"], c.get("latitude"), c.get("longitude"), f"{c.get('name', '')}, {c.get('area', '')}".strip(", "), [safe(f"https://webcams.nyctmc.org/api/cameras/{c['id']}/image", h)])
            for c in listing("https://webcams.nyctmc.org/api/cameras/") if str(c.get("isOnline")).lower() == "true"]

def illinois(h):
    return [cam(p.get("OBJECTID"), la, lo, p.get("CameraLocation"), [safe(p.get("SnapShot"), h)], facing=p.get("CameraDirection"))
            for p, la, lo in features("https://services2.arcgis.com/aIrBD8yn1TDTEXoz/arcgis/rest/services/TrafficCamerasTM_Public/FeatureServer/0") if str(p.get("TooOld")).lower() != "true"]

def washington(h):
    return [cam(p.get("OBJECTID"), la, lo, p.get("CameraTitle"), [safe(p.get("ImageURL"), h)], facing=p.get("CompassDirection"))
            for p, la, lo in features("https://data.wsdot.wa.gov/arcgis/rest/services/TravelInformation/TravelInfoCamerasWeather/FeatureServer/0")]

def florida(h):
    out = {}
    for p, la, lo in features("https://services.arcgis.com/3wFbqsFPLeKqOlIK/arcgis/rest/services/FL511_Traffic_Cameras/FeatureServer/0"):
        i = safe(p.get("IMAGE"), h)
        out.setdefault(i, cam(re.sub(r"\D", "", i.rsplit("/", 1)[-1]) or p.get("OBJECTID_1"), la, lo, text(p.get("DESCRIPT")) or p.get("HIGHWAY"), [i], facing=p.get("DIRECTION")))
    return by_site(out.values())

def oregon(h):
    return by_site(cam(p.get("attributes_cameraId"), la, lo, p.get("attributes_title"), [safe(p.get("attributes_filename"), h)])
                   for p, la, lo in features("https://services.arcgis.com/uUvqNMGPm7axC2dD/arcgis/rest/services/TripCheck_Cameras/FeatureServer/0"))

def iowa(h):
    return by_site(cam(p.get("COMMON_ID") or p.get("device_id"), la, lo, p.get("Desc_") or p.get("ImageName"), [safe(p.get("ImageURL"), h)])
                   for p, la, lo in features("https://services.arcgis.com/8lRhdTsQyJpO52F1/arcgis/rest/services/Traffic_Cameras_View/FeatureServer/0"))

def kentucky(h):
    return [cam(p.get("id") or p.get("OBJECTID"), la, lo, p.get("description") or p.get("name"), [safe(p.get("snapshot"), h)], facing=p.get("direction"))
            for p, la, lo in features("https://services2.arcgis.com/CcI36Pduqd0OR4W9/ArcGIS/rest/services/trafficCamerasCur_Prd/FeatureServer/0") if str(p.get("status") or "online").lower() == "online"]

def minnesota(h):
    out = []
    for c in listing("https://data.dot.state.mn.us/iris/camera_pub"):
        n, views = str(c.get("name") or ""), [v for v in c.get("views") or [] if isinstance(v, int)]
        if c.get("publish") is not True or not re.fullmatch(r"[A-Za-z0-9-]{1,24}", n):
            continue
        img = f"https://video.dot.state.mn.us/video/image/metro/{n}"
        out.append(cam(n, c.get("lat"), c.get("lon"), c.get("location"), [f"{img}?view={v}" for v in views] or [img],
                       f"https://video.dot.state.mn.us/public/{n}.stream/playlist.m3u8" if c.get("streamable") is True and not views else "", facing=c.get("road_dir")))
    return out

def michigan(h):
    out = []
    for c in listing("https://mdotjboss.state.mi.us/MiDrive/camera/list"):
        county = html.unescape(str(c.get("county") or ""))
        at, src = re.search(r"lat=(-?[\d.]+)&lon=(-?[\d.]+)", county), re.search(r"src\s*=\s*[\"']([^\"']+)", str(c.get("image") or ""))
        num, way = re.search(r"[?&]id=(\d+)", county), re.search(r"traveling (north|south|east|west)", str(c.get("direction") or ""), re.I)
        if at and src:
            out.append(cam(num[1] if num else at[0], at[1], at[2], f"{text(c.get('route'))} {text(c.get('location'))}", [safe(html.unescape(src[1]), h)], facing=way and way[1]))
    return out

def alabama(h):
    out = []
    for c in listing("https://api.algotraffic.com/v4.0/Cameras"):
        loc = c.get("location") or {}
        if c.get("accessLevel") == "Public":
            out.append(cam(c.get("id"), loc.get("latitude"), loc.get("longitude"), " at ".join(filter(None, (text(loc.get("displayRouteDesignator")), text(loc.get("displayCrossStreet"))))),
                           [safe(c.get("snapshotImageUrl"), h)], safe((c.get("playbackUrls") or {}).get("hls"), h), facing=loc.get("direction")))
    return out

def south_carolina(h):
    out = []
    for p, la, lo in points(listing("https://sc.cdn.iteris-atis.com/geojson/icons/metadata/icons.cameras.geojson").get("features", [])):
        if p.get("active") is not False:
            still = re.sub(r"/thumbs/([\w-]+)\.flv\.png$", r"/\1.png", safe(p.get("image_url"), h))
            out.append(cam(p.get("name"), la, lo, p.get("description"), [still], "" if p.get("problem_stream") else safe(p.get("https_url"), h), facing=p.get("direction")))
    return out

def _atis(st):
    def run(h):
        out = []
        for kind in ("cameras", "rwis"):
            for p, la, lo in points(listing(f"https://{st}.cdn.iteris-atis.com/geojson/icons/metadata/icons.{kind}.geojson").get("features", [])):
                views = [v for v in p.get("cameras") or [] if isinstance(v, dict)]
                if views:
                    out.append(cam(p.get("id") or p.get("name") or f"{la}-{lo}", la, lo, p.get("name") or p.get("description") or views[0].get("description"), [safe(v.get("image"), h) for v in views]))
        return by_site(out)
    return run

def missouri(h):
    return [cam(re.sub(r"^.*/rtplive/|/playlist\.m3u8$", "", u), c.get("y"), c.get("x"), str(c.get("location") or "").replace("_", " "), hls=u)
            for c in listing("https://traveler.modot.org/timconfig/feed/desktop/StreamingCams2.json") if (u := safe(c.get("html"), h))]

def maryland(h):
    return [cam(c["id"], c.get("lat"), c.get("lon"), c.get("description") or c.get("name"), hls=safe(f"https://{c.get('cctvIp')}/rtplive/{c['id']}/playlist.m3u8", h))
            for c in listing("https://chartexp1.sha.maryland.gov/CHARTExportClientService/getCameraMapDataJSON.do").get("data", [])
            if re.fullmatch(r"[0-9a-fA-F]{8,64}", str(c.get("id"))) and c.get("opStatus") == "OK" and c.get("commMode") == "ONLINE"]

def delaware(h):
    return [cam(c.get("id"), c.get("lat"), c.get("lon"), c.get("title"), hls=safe((c.get("urls") or {}).get("m3u8s"), h))
            for c in listing("https://tmc.deldot.gov/json/videocamera.json").get("videoCameras", []) if c.get("enabled") is not False and c.get("status") == "Active"]

def austin(h):
    return [cam(c.get("camera_id"), *reversed(((c.get("location") or {}).get("coordinates") or [0, 0])[:2]), text(c.get("location_name")).title(), [safe(c.get("screenshot_address"), h)])
            for c in listing("https://data.austintexas.gov/resource/b4k4-adkb.json", params={"camera_status": "TURNED_ON", "$limit": 5000})]

def british_columbia(h):
    out = []
    for c in listing("https://www.drivebc.ca/api/webcams/"):
        if c.get("is_on") and c.get("should_appear", True):
            lon, lat = ((c.get("location") or {}).get("coordinates") or [0, 0])[:2]
            out.append(cam(c["id"], lat, lon, c.get("name"), [safe(f"https://www.drivebc.ca/images/{int(c['id'])}.jpg", h)], facing=c.get("orientation")))
    return by_site(out)

def london(h):
    out = []
    for c in listing("https://api.tfl.gov.uk/Place/Type/JamCam/"):
        p = {a.get("key"): a.get("value") for a in c.get("additionalProperties") or []}
        if p.get("available") == "true":
            out.append(cam(str(c.get("id")).replace("JamCams_", ""), c.get("lat"), c.get("lon"), c.get("commonName"), [_jamcam(p.get("imageUrl"))], clip=_jamcam(p.get("videoUrl")), facing=p.get("view")))
    return out

def _jamcam(u):                                     # a shared Amazon host, so the folder has to match too
    u = safe(u, ("s3-eu-west-1.amazonaws.com",))
    return u if u.startswith("https://s3-eu-west-1.amazonaws.com/jamcams.tfl.gov.uk/") else ""

def finland(h):
    out = []
    for p, la, lo in points(listing("https://tie.digitraffic.fi/api/weathercam/v1/stations", headers={"Digitraffic-User": "TOOB"}).get("features", [])):
        out.append(cam(p.get("id"), la, lo, str(p.get("name") or "").replace("_", " "), [safe(f"https://weathercam.digitraffic.fi/{v['id']}.jpg", h) for v in p.get("presets") or [] if v.get("inCollection")]))
    return out

def new_zealand(h):
    out = []
    for c in ET.fromstring(download("https://trafficnz.info/service/traffic/rest/4/cameras/all")).iter():
        if c.tag.rsplit("}", 1)[-1] == "camera":
            v = {e.tag.rsplit("}", 1)[-1]: (e.text or "").strip() for e in c}
            if v.get("offline") != "true" and v.get("underMaintenance") != "true":
                out.append(cam(v.get("id"), v.get("latitude"), v.get("longitude"), v.get("name"), [safe(urljoin("https://www.trafficnz.info", v.get("imageUrl", "")), h)], facing=v.get("direction")))
    return out

# ── Sources with a free key ───────────────────────────────────────────────────
def _s511(url):
    """The API behind most state 511 sites. Some list one row per view, some group them."""
    def run(h, key):
        d = json.loads(_keyed(url, {"key": key, "format": "json"}))
        out = []
        for c in d if isinstance(d, list) else []:
            low = {k.lower(): v for k, v in c.items()}
            views = [{k.lower(): v for k, v in x.items()} for x in low.get("views") or [low] if isinstance(x, dict)]
            views = [x for x in views if str(x.get("status") or "Enabled").lower() == "enabled"]
            if low.get("disabled") is True or low.get("blocked") is True or not views:
                continue
            road, place = text(low.get("roadway") or low.get("roadwayname")), text(low.get("location") or low.get("name"))
            out.append(cam(low.get("id"), low.get("latitude"), low.get("longitude"), place if road.lower() in place.lower() else f"{road}, {place}".strip(", "),
                           [i for x in views if (i := safe(x.get("url"), h)) and key not in i], next((u for x in views if (u := safe(x.get("videourl"), PLAYABLE)) and key not in u), ""),
                           facing=low.get("direction") or low.get("directionoftravel")))
        return by_site(out)
    return run

PLAYABLE = ("skyvdn.com", "cctv1.dot.wi.gov")       # stream hosts that let a browser play them

def _keyed(url, params=None, headers=None):
    """A request that carries a key: no redirects, and no address in any error."""
    try:
        r = requests.get(url, params=params, headers={**UA, **(headers or {})}, timeout=(10, 60), allow_redirects=False)
    except requests.RequestException as e:
        raise ConnectionError(type(e).__name__) from None
    if r.status_code in (400, 401, 403):
        raise PermissionError("The key was not accepted. New keys can take a while to be approved")
    if r.status_code != 200:
        raise ConnectionError(f"HTTP {r.status_code}")
    return r.content

def ohio(h, key):
    d = json.loads(_keyed("https://publicapi.ohgo.com/api/v1/cameras", {"page-all": "true"}, {"Authorization": f"APIKEY {key}"}))
    return [cam(c.get("id"), c.get("latitude"), c.get("longitude"), c.get("location") or c.get("description"), [safe(v.get("largeUrl") or v.get("smallUrl"), h) for v in c.get("cameraViews") or []])
            for c in d.get("results") or []]

# id: (name, place, website, credit, hosts, function)
FREE = {
    "nyc": ("New York City", "US", "https://webcams.nyctmc.org/", "NYC DOT", ("webcams.nyctmc.org",), nyc),
    "ca": ("California", "US", "https://cwwp2.dot.ca.gov/", "Caltrans", ("dot.ca.gov",), caltrans),
    "fl": ("Florida", "US", "https://fl511.com/", "FL511 / Florida DOT, published by the Florida Division of Emergency Management", ("images-dis.divas.cloud",), florida),
    "il": ("Illinois", "US", "https://www.gettingaroundillinois.com/", "Illinois DOT, CC BY-SA 2.0", ("cctv.travelmidwest.com", "www.lakecountypassage.com"), illinois),
    "wa": ("Washington", "US", "https://wsdot.com/travel/real-time/", "Washington State DOT", ("images.wsdot.wa.gov", "tripcheck.com"), washington),
    "mn": ("Minnesota", "US", "https://511mn.org/", "Minnesota DOT", ("video.dot.state.mn.us",), minnesota),
    "or": ("Oregon", "US", "https://www.tripcheck.com/", "Oregon DOT TripCheck, published by Oregon Emergency Management", ("tripcheck.com",), oregon),
    "ia": ("Iowa", "US", "https://511ia.org/", "Iowa DOT, CC BY 4.0", ("atmsqf.iowadot.gov",), iowa),
    "tx": ("Austin, Texas", "US", "https://data.austintexas.gov/d/b4k4-adkb", "City of Austin", ("cctv.austinmobility.io",), austin),
    "sc": ("South Carolina", "US", "https://www.511sc.org/", "South Carolina DOT", ("us-east-1.skyvdn.com",), south_carolina),
    "mi": ("Michigan", "US", "https://mdotjboss.state.mi.us/MiDrive/", "Michigan DOT", ("micamerasimages.net",), michigan),
    "al": ("Alabama", "US", "https://www.algotraffic.com/", "Alabama DOT", ("api.algotraffic.com", "cdn3.wowza.com"), alabama),
    "md": ("Maryland", "US", "https://chart.maryland.gov/", "Maryland DOT SHA", ("sha.maryland.gov",), maryland),
    "mo": ("Missouri", "US", "https://traveler.modot.org/", "Missouri DOT", ("modot.mo.gov",), missouri),
    "de": ("Delaware", "US", "https://deldot.gov/map/", "Delaware DOT", ("video.deldot.gov",), delaware),
    "ky": ("Kentucky", "US", "https://goky.ky.gov/", "Kentucky Transportation Cabinet", ("www.trimarc.org",), kentucky),
    "sd": ("South Dakota", "US", "https://www.sd511.org/", "South Dakota DOT", ("sd.cdn.iteris-atis.com",), _atis("sd")),
    "mt": ("Montana", "US", "https://www.511mt.net/", "Montana DOT", ("mt.cdn.iteris-atis.com",), _atis("mt")),
    "bc": ("British Columbia", "CA", "https://www.drivebc.ca/", "DriveBC, Open Government Licence", ("www.drivebc.ca",), british_columbia),
    "lon": ("London", "GB", "https://tfl.gov.uk/traffic/status/", "Powered by TfL Open Data", ("s3-eu-west-1.amazonaws.com",), london),
    "fi": ("Finland", "FI", "https://www.digitraffic.fi/", "Fintraffic / digitraffic.fi, CC BY 4.0", ("weathercam.digitraffic.fi",), finland),
    "nz": ("New Zealand", "NZ", "https://www.journeys.nzta.govt.nz/", "NZ Transport Agency", ("www.trafficnz.info", "trafficnz.info"), new_zealand),
}
KEYED = {
    "ny": ("New York State", "US", "https://511ny.org/developers/help", "511NY", ("511ny.org", "webcams.nyctmc.org", "skyvdn.com"), _s511("https://511ny.org/api/getcameras")),
    "oh": ("Ohio", "US", "https://publicapi.ohgo.com/", "OHGO / Ohio DOT", ("itscameras.dot.state.oh.us",), ohio),
    **{k: (n, "US", f"https://{host}/developers/doc", c, (re.sub(r"^www\.", "", host),), _s511(f"https://{host}/api/v2/get/cameras")) for k, n, host, c in (
        ("ga", "Georgia", "511ga.org", "511GA / Georgia DOT"), ("nc", "North Carolina", "www.drivenc.gov", "DriveNC / NCDOT"), ("az", "Arizona", "az511.com", "AZ511 / Arizona DOT"),
        ("wi", "Wisconsin", "511wi.gov", "511 Wisconsin"), ("nv", "Nevada", "www.nvroads.com", "NVRoads / Nevada DOT"), ("ut", "Utah", "www.udottraffic.utah.gov", "Utah DOT"),
        ("la", "Louisiana", "www.511la.org", "511LA / Louisiana DOTD"), ("id", "Idaho", "511.idaho.gov", "511 Idaho"), ("ak", "Alaska", "511.alaska.gov", "511 Alaska"))},
}
SOURCES = {**FREE, **KEYED}


class Cameras:
    def __init__(self, folder, config, save_config):
        self.dir, self.config, self.save_config = Path(folder), config, save_config
        self.lock, self.busy = threading.Lock(), threading.Lock()
        self.lists, self.state, self.by_id, self.packed = {}, {}, {}, None
        self.pictures, self.flight = {}, {}
        for k in SOURCES:
            try:
                d = json.loads(gzip.decompress((self.dir / f"{k}.json.gz").read_bytes()))
                self.lists[k], self.state[k] = d["cameras"], {"updated": d["updated"], "error": ""}
            except (OSError, ValueError, KeyError):
                pass
        self._index()

    def key(self, k):
        return str((self.config.get("CAMERA_KEYS") or {}).get(k) or "")

    def active(self, k):
        return k in FREE or bool(self.key(k))

    # ── Lists ──
    def fetch(self, k):
        name, _, _, _, hosts, run = SOURCES[k]
        try:
            cams = [c for c in (run(hosts, self.key(k)) if k in KEYED else run(hosts)) if c]
            if not cams:
                raise ValueError("The source answered, but listed no cameras")
        except Exception as e:
            why = str(e) if isinstance(e, (PermissionError, ValueError)) and not isinstance(e, json.JSONDecodeError) else "The source did not answer properly"
            log.warning(f"[cameras] {name}: {type(e).__name__}")
            with self.lock:
                self.state[k] = {**self.state.get(k, {"updated": None}), "error": why[:160], "tried": time.time()}
            return
        cams = list({c["id"]: c for c in cams}.values())
        now = datetime.now(timezone.utc).isoformat()
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.dir / f"{k}.tmp"
        tmp.write_bytes(gzip.compress(json.dumps({"updated": now, "cameras": cams}, separators=(",", ":")).encode()))
        tmp.replace(self.dir / f"{k}.json.gz")
        with self.lock:
            self.lists[k], self.state[k] = cams, {"updated": now, "error": ""}
        log.info(f"[cameras] {name}: {len(cams)}")

    def due(self, k, hours=REFRESH_HOURS):
        s = self.state.get(k) or {}
        if s.get("error"):
            return time.time() - s.get("tried", 0) > min(3500, hours * 3600)
        at = s.get("updated")
        return not at or (datetime.now(timezone.utc) - datetime.fromisoformat(at)).total_seconds() > hours * 3600

    def refresh(self, hours=REFRESH_HOURS):
        """Runs hourly: fetches what is older than twelve hours, or failed last time."""
        if not self.busy.acquire(blocking=False):
            return False
        try:
            todo = [k for k in SOURCES if self.active(k) and self.due(k, hours)]
            with ThreadPoolExecutor(5) as pool:
                for _ in pool.map(lambda k: (self.fetch(k), self._index()), todo):
                    pass
        finally:
            self.busy.release()
        return True

    def _index(self):
        with self.lock:
            ids, rows, taken = {}, [], {}
            keys = list(SOURCES)
            for n, k in enumerate(keys):
                if not self.active(k):
                    continue
                for c in self.lists.get(k, ()):
                    # Two agencies often list the same camera: the first one keeps the spot
                    if taken.setdefault((round(c["lat"], 4), round(c["lon"], 4)), k) != k:
                        continue
                    ids[f"{k}:{c['id']}"] = c
                    rows.append([c["id"], n, c["lat"], c["lon"], c["name"], 1 if c["hls"] or c["clip"] else 0])
            self.by_id = ids
            self.packed = gzip.compress(json.dumps({"keys": keys, "cameras": rows}, separators=(",", ":")).encode(), 6)
            self.counts = {k: 0 for k in keys}
            for r in rows:
                self.counts[keys[r[1]]] += 1

    def status(self):
        return [{"id": k, "name": s[0], "country": s[1], "url": s[2], "credit": s[3], "count": self.counts.get(k, 0), "needs_key": k in KEYED, "has_key": bool(self.key(k)),
                 "active": self.active(k), "updated": (self.state.get(k) or {}).get("updated"), "error": (self.state.get(k) or {}).get("error", "") if self.active(k) else ""} for k, s in SOURCES.items()]

    # ── Pictures ──
    def picture(self, cid, view):
        """(type, bytes). Several viewers of one camera cause one request to the agency."""
        c = self.by_id.get(cid)
        if not c or not 0 <= view < len(c["images"]):
            return None
        slot = (cid, view)
        with self.lock:
            hit = self.pictures.get(slot)
            if hit and time.monotonic() - hit[0] < 4:
                return hit[1]
            gate = self.flight.setdefault(slot, threading.Lock())
        with gate:
            hit = self.pictures.get(slot)
            if hit and time.monotonic() - hit[0] < 4:
                return hit[1]
            try:
                got = self._load(c["images"][view], SOURCES[cid.split(":", 1)[0]][4])
            finally:
                with self.lock:
                    self.flight.pop(slot, None)
            with self.lock:
                self.pictures = {k: v for k, v in self.pictures.items() if time.monotonic() - v[0] < 4}
                self.pictures[slot] = (time.monotonic(), got)
            return got

    @staticmethod
    def _load(url, hosts):
        for _ in range(4):
            with requests.get(url, headers={**UA, "Accept": "image/*", "Cache-Control": "no-cache"}, timeout=(5, 12), stream=True, allow_redirects=False) as r:
                if r.is_redirect:
                    url = safe(urljoin(url, r.headers.get("Location", "")), hosts)       # never off the source's own hosts
                    if not url:
                        break
                    continue
                r.raise_for_status()
                body = b""
                for part in r.iter_content(65536):
                    body += part
                    if len(body) > MAX_IMAGE:
                        raise ValueError("too large")
                kind = "image/jpeg" if body[:2] == b"\xff\xd8" else "image/png" if body[:4] == b"\x89PNG" else "image/gif" if body[:3] == b"GIF" else "image/webp" if body[8:12] == b"WEBP" else ""
                if not kind:
                    raise ValueError("not a picture")
                return kind, body
        raise ValueError("redirected elsewhere")


cams = None

def init(app, folder, config, save_config):
    global cams
    cams = Cameras(folder, config, save_config)
    app.register_blueprint(bp)
    return cams

@bp.route("")
def all_cameras():
    r = Response(cams.packed, content_type="application/json")
    r.headers["Content-Encoding"] = "gzip"
    r.headers["Cache-Control"] = "no-store"
    return r

@bp.route("/sources")
def sources():
    return jsonify({"data": cams.status(), "total": len(cams.by_id), "busy": cams.busy.locked()})

@bp.route("/one/<path:cid>")
def one(cid):
    c = cams.by_id.get(cid)
    if not c:
        return jsonify({"error": "This camera is no longer listed"}), 404
    s = SOURCES[cid.split(":", 1)[0]]
    return jsonify({**{k: c[k] for k in ("lat", "lon", "name", "hls", "clip", "facing")}, "id": cid, "views": len(c["images"]), "region": s[0], "credit": s[3], "url": s[2]})

@bp.route("/image/<path:cid>")
def image(cid):
    """No login, because an <img> cannot send one. Serves listed public cameras only."""
    try:
        got = cams.picture(cid, request.args.get("v", 0, type=int))
    except (requests.RequestException, ValueError):
        return "The camera did not send a picture", 502
    if not got:
        return "Unknown camera", 404
    r = Response(got[1], content_type=got[0])
    r.headers["Cache-Control"] = "no-store"
    return r

@bp.route("/refresh", methods=["POST"])
def refresh():
    threading.Thread(target=cams.refresh, args=(0.1,), daemon=True).start()
    return jsonify({"message": "Checking every camera source"})

@bp.route("/keys/<k>", methods=["POST", "DELETE"])
def keys(k):
    if k not in KEYED:
        return jsonify({"error": "Unknown source"}), 404
    kept = dict(cams.config.get("CAMERA_KEYS") or {})
    if request.method == "DELETE":
        kept.pop(k, None)
    else:
        value = str((request.get_json(silent=True) or {}).get("key") or "").strip()
        if not re.fullmatch(r"[\x21-\x7e]{8,200}", value):
            return jsonify({"error": "That does not look like a key"}), 400
        kept[k] = value
    cams.config["CAMERA_KEYS"] = kept
    cams.save_config()
    g.audit = SOURCES[k][0]
    if request.method == "POST":
        cams.fetch(k)
    cams._index()
    s = next(x for x in cams.status() if x["id"] == k)
    return jsonify(s)
