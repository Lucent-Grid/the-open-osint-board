"""HTTP API of the knowledge graph."""

from flask import Blueprint, jsonify, request

bp = Blueprint("knowledge", __name__, url_prefix="/api/graph")
graph = None


def init(app, g):
    global graph
    graph = g
    app.register_blueprint(bp)


@bp.route("/search")
def search():
    return jsonify({"data": graph.search(request.args.get("q", "")[:200])})


@bp.route("/node")
def node():
    n = graph.node(request.args.get("id", "")[:2100], min(500, max(1, request.args.get("limit", 12, type=int))))
    return jsonify(n) if n else (jsonify({"error": "Nothing is stored about this yet"}), 404)


@bp.route("/entities/<any('intrusion-set',malware,tool,campaign):kind>")
def entities(kind):
    total, items = graph.entities(kind, request.args.get("q", "").strip()[:100], max(0, request.args.get("offset", 0, type=int)), min(200, max(1, request.args.get("size", 50, type=int))))
    return jsonify({"total": total, "data": items})


@bp.route("/exposure")
def exposure():
    return jsonify({"data": graph.exposure()})


@bp.route("/bundle/<eid>")
def bundle(eid):
    if not graph.db.one("SELECT id FROM entities WHERE id=?", (eid,)):
        return jsonify({"error": "Not found"}), 404
    return jsonify(graph.bundle(eid))
