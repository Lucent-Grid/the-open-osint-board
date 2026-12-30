"""Camera sources, with answers shaped like the real ones (checked December 2026)."""
import gzip, json, threading
import pytest, requests
import cameras as C
from cameras import Cameras

JPG = b"\xff\xd8\xff" + b"x" * 50
geo = lambda *fs, **k: {"type": "FeatureCollection", "features": [{"type": "Feature", "geometry": {"type": "Point", "coordinates": [lo, la]}, "properties": p} for la, lo, p in fs], **k}
WEB = {
    "webcams.nyctmc.org/api/cameras/": [{"id": "4f8c-1", "name": "Central Park West @ 65 St", "latitude": 40.7718, "longitude": -73.9792, "area": "Manhattan", "isOnline": "true"}, {"id": "off", "name": "x", "latitude": 40.1, "longitude": -73.1, "isOnline": "false"}],
    "cctvStatusD07": {"data": [{"cctv": {"index": "1", "inService": "true", "location": {"locationName": "12 - I-110 : (196) Avenue 26", "latitude": "34.0837", "longitude": "-118.2215", "direction": "South"},
                                         "imageData": {"streamingVideoURL": "https://wzmedia.dot.ca.gov/D7/CCTV-1.stream/playlist.m3u8", "static": {"currentImageURL": "https://cwwp2.dot.ca.gov/data/d7/cctv/image/a/a.jpg"}}}}]},
    "cctvStatus": {"data": []},
    "TrafficCamerasTM_Public": geo((42.17, -88.07, {"OBJECTID": 1, "CameraLocation": "US 12 at Cuba", "CameraDirection": "E", "SnapShot": "https://www.lakecountypassage.com/snapshots/US_12_@_Cuba_cctv.jpg", "TooOld": "false"}), (42, -88, {"OBJECTID": 2, "SnapShot": "https://www.lakecountypassage.com/b.jpg", "TooOld": "true"})),
    "TravelInfoCamerasWeather": geo((45.62, -122.67, {"OBJECTID": 1001, "CameraTitle": "I-5 at Interstate Bridge", "ImageURL": "https://www.tripcheck.com/RoadCams/cams/I-5%20Bridge%20SB_pid4676.jpg", "CompassDirection": "S"})),
    "FL511_Traffic_Cameras": geo((29.18, -82.18, {"OBJECTID_1": 1, "DESCRIPT": "I-75 @ MM 352 NB", "DIRECTION": "N", "IMAGE": "https://images-dis.divas.cloud/DGI/chan-9422_h.jpg"})),
    "TripCheck_Cameras": geo((42.29, -122.99, {"attributes_cameraId": 451, "attributes_title": "OR238 at Jacksonville Hill", "attributes_filename": "https://tripcheck.com/RoadCams/cams/Jacksonville Hill WB_pid1980.JPG"}),
                             (42.29, -122.99, {"attributes_cameraId": 452, "attributes_title": "Other way", "attributes_filename": "https://tripcheck.com/RoadCams/cams/Jacksonville Hill EB_pid1981.JPG"})),
    "Traffic_Cameras_View": geo((42.41, -90.69, {"COMMON_ID": "DQTV37", "Desc_": "DQ - US 151", "ImageURL": "https://atmsqf.iowadot.gov/SNAPSHOTS/PUBLIC/Metro/dqtv37lb.jpeg"})),
    "trafficCamerasCur_Prd": geo((38.3, -85.7, {"OBJECTID": 1, "description": "No https", "snapshot": "http://pws.trafficwise.org/a.jpg"}), (38.2, -85.6, {"OBJECTID": 2, "description": "I-64", "snapshot": "https://www.trimarc.org/images/a.jpg", "status": "Online"})),
    "iris/camera_pub": [{"name": "C001", "publish": True, "streamable": True, "location": "T.H.36 WB @ Cleveland Ave", "road_dir": "WB", "lat": 45.01, "lon": -93.18, "views": []}, {"name": "V1", "publish": True, "streamable": False, "location": "Site", "lat": 46, "lon": -94, "views": [1, 2]}],
    "MiDrive": [{"route": "11 Mile", "county": "Wayne County <a href='/MiDrive/map?cameras=true&lat=42.491304&lon=-83.04479&zoom=15&id=1129' target='_blank'>Go to</a>", "location": "@ Mound NB", "direction": "Traffic closest to camera is traveling north.", "image": "<img src='https://micamerasimages.net/thumbs/semtoc_cam_253.flv.jpg?item=1'>"}],
    "algotraffic": [{"id": 31385, "accessLevel": "Public", "location": {"latitude": 30.53, "longitude": -88.23, "displayRouteDesignator": "I-10", "displayCrossStreet": "McDonald Rd", "direction": "East"}, "playbackUrls": {"hls": "https://cdn3.wowza.com/5/x/playlist.m3u8"}, "snapshotImageUrl": "https://api.algotraffic.com/v4/Cameras/31385/snapshot.jpg"}],
    "sc.cdn.iteris": geo((33.84, -79.06, {"name": "50001", "description": "US 501 N @ 16th Ave", "direction": "NB", "active": True, "problem_stream": False, "https_url": "https://s18.us-east-1.skyvdn.com/rtplive/50001/playlist.m3u8", "image_url": "https://scdotsnap.us-east-1.skyvdn.com/thumbs/50001.flv.png"})),
    "sd.cdn.iteris": geo((44, -100, {"name": "I-90", "cameras": [{"image": "https://sd.cdn.iteris-atis.com/a.jpg"}, {"image": "https://sd.cdn.iteris-atis.com/b.jpg"}]})), "mt.cdn.iteris": geo((46, -110, {"name": "I-15", "cameras": [{"image": "https://mt.cdn.iteris-atis.com/a.jpg"}]})),
    "StreamingCams2": [{"location": "I-70_at_X", "x": -90.2, "y": 38.6, "html": "https://sfs02.modot.mo.gov/rtplive/CAM1/playlist.m3u8"}, {"location": "no", "x": -90.1, "y": 38.5, "html": "https://6ae1.streamlock.net/live/a.stream/playlist.m3u8"}],
    "chartexp1": {"data": [{"id": "7a00a1dc01250075004d823633235daa", "cctvIp": "strmr5.sha.maryland.gov", "lat": 39.27, "lon": -77.32, "opStatus": "OK", "commMode": "ONLINE", "description": "I-270 & Old Hundred Rd"}]},
    "deldot": {"videoCameras": [{"id": "K1", "title": "US 13", "lat": 39.1, "lon": -75.5, "enabled": True, "status": "Active", "urls": {"m3u8s": "https://video.deldot.gov/live/K1.stream/playlist.m3u8"}}]},
    "austintexas": [{"camera_id": "229", "location_name": " BEN WHITE BLVD / LAMAR", "screenshot_address": "https://cctv.austinmobility.io/image/229.jpg", "location": {"type": "Point", "coordinates": [-97.79, 30.23]}}],
    "drivebc": [{"id": 560, "name": "BC-Alberta Border", "is_on": True, "should_appear": True, "orientation": "W", "location": {"type": "Point", "coordinates": [-118.46, 52.88]}}],
    "tfl.gov.uk": [{"id": "JamCams_00002.00865", "commonName": "A406 Billet Upass E", "lat": 51.6, "lon": -0.0159, "additionalProperties": [{"key": "available", "value": "true"}, {"key": "view", "value": "West"}, {"key": "imageUrl", "value": "https://s3-eu-west-1.amazonaws.com/jamcams.tfl.gov.uk/00002.00865.jpg"}, {"key": "videoUrl", "value": "https://s3-eu-west-1.amazonaws.com/jamcams.tfl.gov.uk/00002.00865.mp4"}]}],
    "digitraffic": geo((60.05, 23.99, {"id": "C01503", "name": "kt51_Inkoo", "presets": [{"id": "C0150301", "inCollection": True}, {"id": "C0150302", "inCollection": False}]})),
    "trafficnz": b"<response><camera><id>714</id><name>SH1 Tinwald </name><latitude>-43.91</latitude><longitude>171.72</longitude><imageUrl>/camera/714.jpg</imageUrl><offline>false</offline><underMaintenance>false</underMaintenance><direction>Southbound</direction><region><id>11</id><name>Canterbury</name></region></camera></response>",
}
def fake_download(url, **kw):
    v = next((v for k, v in WEB.items() if k in url), None)
    if v is None:
        raise requests.ConnectionError(url)
    return v if isinstance(v, bytes) else json.dumps(v).encode()

@pytest.fixture
def cams(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "download", fake_download)
    return Cameras(tmp_path / "cams", {}, lambda: None)

def listed(c): return json.loads(gzip.decompress(c.packed))

def test_every_free_source_is_read(cams):
    assert cams.refresh()
    s = {x["id"]: x for x in cams.status()}
    assert {k for k in C.FREE if s[k]["error"] or not s[k]["count"]} == set()
    one = cams.by_id
    assert one["ca:7-1"]["name"] == "I-110 : (196) Avenue 26" and one["ca:7-1"]["hls"] and one["ca:7-1"]["facing"] == "south"
    assert one["mi:1129"]["name"] == "11 Mile @ Mound NB" and (one["mi:1129"]["lat"], one["mi:1129"]["facing"]) == (42.4913, "north")
    assert one["or:451"]["images"] == [f"https://tripcheck.com/RoadCams/cams/Jacksonville%20Hill%20{d}.JPG" for d in ("WB_pid1980", "EB_pid1981")]
    assert one["wa:1001"]["images"][0].endswith("I-5%20Bridge%20SB_pid4676.jpg")
    assert len(one["mn:V1"]["images"]) == 2 and not one["mn:V1"]["hls"] and one["mn:C001"]["hls"]
    assert one["nz:714"]["name"] == "SH1 Tinwald" and one["lon:00002.00865"]["clip"] and one["sc:50001"]["images"] == ["https://scdotsnap.us-east-1.skyvdn.com/50001.png"]
    assert "nyc:off" not in one and s["ky"]["count"] == 1 and s["mo"]["count"] == 1 and s["il"]["count"] == 1
    assert not s["ny"]["active"] and not cams.due("ca")

def test_failure_keeps_the_last_list_and_survives_a_restart(cams, monkeypatch, tmp_path):
    cams.refresh()
    n = len(cams.by_id)
    monkeypatch.setattr(C, "download", lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError("https://secret")))
    cams.refresh(-1)                                                            # -1: also due when the clock has not moved yet
    s = cams.status()
    assert len(cams.by_id) == n and all(x["error"] == "The source did not answer properly" for x in s if x["active"])
    again = Cameras(tmp_path / "cams", {}, lambda: None)
    assert len(again.by_id) == n and listed(again)["cameras"]
    monkeypatch.setattr(C, "download", lambda *a, **k: b"[]")
    cams.fetch("nyc")
    assert cams.lists["nyc"]                                                    # an empty answer is a problem, not news

def test_addresses_outside_the_source_are_dropped():
    h = ("example.org",)
    for bad in ("https://example.org.evil.net/a.jpg", "https://evil.net/example.org", "ftp://example.org/a", "https://u:p@example.org/a", "https://example.org:8080/a", "https://127.0.0.1/a", "javascript:alert(1)", "https://example.org\\@evil.net/", None, "https://[bad"):
        assert C.safe(bad, h) == "", bad
    assert C.safe("http://cam.example.org/a b.jpg?x=1", h) == "https://cam.example.org/a%20b.jpg?x=1"
    assert C._jamcam("https://s3-eu-west-1.amazonaws.com/other-bucket/a.jpg") == ""
    assert C.cam(1, 0, 0, "x", ["https://a"]) is None and C.cam(1, 5, 5, "x") is None
    assert "<" not in C.cam(1, 5, 5, "&lt;img src=x onerror=alert(1)&gt; Main", ["https://a"])["name"]

class Reply:
    def __init__(self, body=b"", code=200, loc=""): self.body, self.status_code, self.headers, self.content = body, code, {"Location": loc}, body
    is_redirect = property(lambda s: s.status_code == 302)
    def raise_for_status(self):
        if self.status_code >= 400: raise requests.HTTPError(str(self.status_code))
    def iter_content(self, n): yield self.body
    def __enter__(self): return self
    def __exit__(self, *a): pass

def test_pictures(cams, monkeypatch):
    cams.refresh()
    calls = []
    def get(url, **k):
        calls.append(url); assert k["allow_redirects"] is False
        return answers.pop(0)
    monkeypatch.setattr(C.requests, "get", get)
    cid = "nyc:4f8c-1"
    answers = [Reply(JPG)]
    out = []
    ts = [threading.Thread(target=lambda: out.append(cams.picture(cid, 0))) for _ in range(5)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert out == [("image/jpeg", JPG)] * 5 and len(calls) == 1                  # five viewers, one request
    assert cams.picture(cid, 7) is None and cams.picture("nyc:nope", 0) is None and cams.picture(cid, -1) is None
    for reply in (Reply(b"<html>login</html>"), Reply(code=302, loc="http://169.254.169.254/x"), Reply(code=404)):
        cams.pictures.clear(); answers = [reply]
        with pytest.raises((ValueError, requests.RequestException)):
            cams.picture(cid, 0)
    cams.pictures.clear(); answers = [Reply(code=302, loc="/moved.jpg"), Reply(JPG)]
    assert cams.picture(cid, 0) and calls[-1] == "https://webcams.nyctmc.org/moved.jpg"

def test_keyed_sources(cams, monkeypatch):
    cams.refresh()
    flat = [{"ID": "A1", "Latitude": 42.65, "Longitude": -73.75, "Name": "I-90 at Exit 5", "RoadwayName": "I-90", "DirectionOfTravel": "Eastbound", "Url": "https://511ny.org/map/Cctv/1", "VideoUrl": "https://s51.nysdot.skyvdn.com/rtplive/R1/playlist.m3u8", "Disabled": False, "Blocked": False},
            {"ID": "A2", "Latitude": 40.7718, "Longitude": -73.9792, "Name": "Same as NYC DOT", "Url": "https://511ny.org/map/Cctv/2"}, {"ID": "A3", "Latitude": 41, "Longitude": -74, "Name": "Off", "Url": "https://511ny.org/map/Cctv/3", "Disabled": True}]
    site = [{"Id": 7, "Roadway": "I-10", "Location": "MP 5", "Latitude": 33.4, "Longitude": -112, "Views": [{"Url": "https://az511.com/map/Cctv/7", "Status": "Enabled"}, {"Url": "https://az511.com/map/Cctv/8", "Status": "Disabled"}]}]
    seen = []
    def get(url, params=None, **k):
        seen.append((url, params, k["allow_redirects"]))
        return Reply(json.dumps(flat if "511ny" in url else site).encode()) if params["key"] == "good-key-1" else Reply(code=400)
    monkeypatch.setattr(C.requests, "get", get)
    cams.config["CAMERA_KEYS"] = {"ny": "good-key-1", "az": "good-key-1", "ga": "wrong-key-1"}
    cams.refresh()
    s = {x["id"]: x for x in cams.status()}
    assert cams.by_id["ny:A1"]["hls"] and "ny:A2" not in cams.by_id and "ny:A3" not in cams.by_id and s["ny"]["count"] == 1
    assert cams.by_id["az:7"]["name"] == "I-10, MP 5" and len(cams.by_id["az:7"]["images"]) == 1
    assert "not accepted" in s["ga"]["error"] and not any(x[2] for x in seen)
    assert "good-key-1" not in json.dumps([s, listed(cams)])

def test_only_operators_change_keys(tmp_path, monkeypatch):
    import importlib, shutil, sys
    from test_access import BACKEND, OURS, call
    shutil.copytree(BACKEND, tmp_path / "backend", ignore=shutil.ignore_patterns("data", "tests", "config.json", "__pycache__"))
    (tmp_path / "frontend").mkdir()
    keep = {m: sys.modules.pop(m) for m in list(sys.modules) if m in OURS or m.startswith("netpulse")}
    monkeypatch.syspath_prepend(str(tmp_path / "backend"))
    try:
        s = importlib.import_module("server")
        boss = call(s, "POST", "/api/auth/users", json={"username": "boss", "password": "password1"}).get_json()["token"]
        call(s, "POST", "/api/auth/users", boss, json={"username": "ann", "password": "password2"})
        ann = call(s, "POST", "/api/auth/login", json={"username": "ann", "password": "password2"}).get_json()["token"]
        s.traffic.fetch = lambda k: None
        assert call(s, "GET", "/api/cameras").status_code == 401
        assert json.loads(gzip.decompress(call(s, "GET", "/api/cameras", ann).data))["cameras"] == []
        assert call(s, "POST", "/api/cameras/keys/ny", ann, json={"key": "abcdefgh12"}).status_code == 403 and call(s, "POST", "/api/cameras/refresh", ann).status_code == 403
        assert call(s, "POST", "/api/cameras/keys/ny", boss, json={"key": "a b"}).status_code == 400
        r = call(s, "POST", "/api/cameras/keys/ny", boss, json={"key": "abcdefgh12"})
        assert r.get_json()["has_key"] and "abcdefgh12" not in r.get_data(as_text=True) and s.CONFIG["CAMERA_KEYS"] == {"ny": "abcdefgh12"}
        assert call(s, "DELETE", "/api/cameras/keys/ny", boss).get_json()["has_key"] is False
        assert call(s, "GET", "/api/cameras/image/nyc:none").status_code == 404
        assert "abcdefgh12" not in call(s, "GET", "/api/audit", boss).get_data(as_text=True)
    finally:
        for m in [m for m in sys.modules if m in OURS or m.startswith("netpulse")]:
            del sys.modules[m]
        sys.modules.update(keep)
