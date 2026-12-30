"""Independent single-role publisher. Run on separate hosts with separate attached identities."""
import argparse
import json
import re
import time

from .gcp_archive import Bucket, Destination, PROJECT
from .gcp_firewall_pipeline import Firewall, EffectiveFirewallReadback
from .gcp_pilot_io import Unavailable, epoch, timestamp

MON = "https://monitoring.googleapis.com/v3/projects/"
UPTIME = "monitoring.googleapis.com/uptime_check/check_passed"


class Compute:
    mode = "live"

    def __init__(self, google, project):
        self.google, self.project = google, project

    def request(self, method, path, **kwargs):
        if method != "GET" or not path.startswith("/compute/v1/projects/" + self.project + "/"):
            raise Unavailable("Outside observer project")
        return self.google.call("GET", "https://compute.googleapis.com"+path, **kwargs).json()


def uptime(google, project, check, earliest, now):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,160}", check):
        raise ValueError("Invalid uptime check id")
    result = google.call("GET", MON+project+"/timeSeries", params={
        "filter": f'metric.type = "{UPTIME}" AND metric.labels.check_id = "{check}"',
        "interval.startTime":timestamp(max(earliest, now-120)), "interval.endTime":timestamp(now),
        "view":"FULL", "pageSize":100}).json()
    if result.get("nextPageToken") or not result.get("timeSeries"):
        raise Unavailable("Incomplete private uptime evidence")
    observations = []
    for series in result["timeSeries"]:
        metric = series["metric"]
        point = series["points"][0]
        stamp = epoch(point["interval"]["endTime"])
        passed = point["value"]["boolValue"]
        if (metric["type"] != UPTIME or metric["labels"]["check_id"] != check
                or series["resource"]["labels"]["project_id"] != project
                or type(passed) is not bool or not max(earliest,now-120) <= stamp <= now):
            raise Unavailable("Unexpected uptime evidence")
        observations.append((stamp,passed))
    if len({value for _,value in observations}) != 1:
        raise Unavailable("Conflicting uptime locations")
    return min(observations)


def publish(google, options, case, now):
    if (case["scope"],case["project"],case["asset_id"],case["rule_id"]) != (
            options.scope, options.project, options.instance, options.policy):
        raise Unavailable("Case outside independently assigned scope")
    if case["mode"] != "live" or case["status"] not in ("observing","verifying","rollback_verifying"):
        raise Unavailable("No active observation phase")
    earliest = case["phase_at"] + (30 if case.get("effect_operation") else 0)
    if not earliest <= now < case["created_at"] + 900:
        raise Unavailable("Outside observation interval")
    labels = {k:case[k] for k in ("scope","asset_id","rule_id","project","service","challenge")}
    labels["operation"] = case.get("effect_operation") or "baseline"
    revision = case.get("effect_revision") or case["policy_revision"]
    labels["revision"] = revision
    if options.role == "policy":
        firewall = Firewall(**case["review"]["firewall"])
        actual, value, route = EffectiveFirewallReadback(Compute(google,options.project),firewall).observe(case)
        if actual != revision:
            raise Unavailable("Unexpected Compute fingerprint")
        labels["private_route"] = route
        observed = now
    else:
        primary = uptime(google,options.uptime_project,options.primary_check,earliest,now)
        fallback = uptime(google,options.uptime_project,options.fallback_check,earliest,now)
        observed = min(primary[0],fallback[0])
        value = fallback[1] if case["status"] == "rollback_verifying" else primary[1]
        labels.update(fallback_route=case["rollback"]["private_route"],fallback_ready=str(fallback[1]).lower())
    series = {"resource":{"type":"global","labels":{"project_id":options.destination}},
              "metric":{"type":"custom.googleapis.com/aegis/pilot/"+options.role+"_read","labels":labels},
              "metricKind":"GAUGE","valueType":"BOOL",
              "points":[{"interval":{"endTime":timestamp(observed)},"value":{"boolValue":value}}]}
    google.call("POST",MON+options.destination+"/timeSeries",json={"timeSeries":[series]},accepted=(200,204))


class Feed:
    def __init__(self, scope):
        self.scope, self.cursor, self.case = scope, 0, None
        self.stopped = False

    def update(self, bucket):
        while (data := bucket.read(self.cursor+1)) is not None:
            row = json.loads(data)
            if row["seq"] != self.cursor+1:
                raise Unavailable("Invalid journal offset")
            if row["event"] == "global_stop":
                self.stopped = True
            if row["event"] == "rearmed":
                self.stopped = False
                self.case = None
            if row["scope"] == self.scope:
                detail = json.loads(row["data"])
                if row["event"] in ("opened","observation_required"):
                    self.case = detail
                elif detail.get("status") in ("cancelled","rolled_back","verified","held","applying","rolling_back"):
                    self.case = None
            self.cursor += 1
        return None if self.stopped else self.case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role",choices=("policy","health"))
    for key in ("bucket","scope","project","instance","policy","policy-project","health-project"):
        parser.add_argument("--"+key,required=True)
    for key in ("uptime-project","primary-check","fallback-check"):
        parser.add_argument("--"+key)
    options = parser.parse_args()
    config = Destination(bucket=options.bucket,policy_project=options.policy_project,
                         health_project=options.health_project,days=90)
    if (not re.fullmatch(PROJECT,options.project)
            or len({options.project,options.policy_project,options.health_project}) != 3):
        parser.error("Use three distinct projects")
    if options.role == "health" and (not re.fullmatch(PROJECT,options.uptime_project or "")
            or not options.primary_check or not options.fallback_check or options.primary_check == options.fallback_check):
        parser.error("Configure two separate uptime checks and their source project")
    options.destination = getattr(config,options.role+"_project")
    feed = Feed(options.scope)
    last = None
    while True:
        try:
            bucket = Bucket(config)
            case = feed.update(bucket)
            if feed.stopped:
                print("Console stopped",flush=True)
                return
            now = time.time()
            if case and (not last or last[0] != case["challenge"] or now-last[1] >= 60):
                publish(bucket.google,options,case,now)
                last = case["challenge"],now
                print("Published",options.role,"for case",case["id"],flush=True)
        except Exception as exc:
            print("Observation withheld",type(exc).__name__,flush=True)
        time.sleep(10)


if __name__ == "__main__":
    main()
