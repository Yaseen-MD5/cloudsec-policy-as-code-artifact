#!/usr/bin/env python3
import argparse, json
from pathlib import Path

def actions_from_policy(obj):
    # Accept a policy document directly or the policy field returned by Access Analyzer.
    if "generatedPolicyResult" in obj:
        obj = obj["generatedPolicyResult"].get("generatedPolicies", [{}])[0].get("policy","{}")
        if isinstance(obj, str): obj = json.loads(obj)
    actions = set()
    for s in obj.get("Statement", []):
        a = s.get("Action", [])
        if isinstance(a, str): a=[a]
        actions.update(a)
    return actions

def score(pred, truth):
    tp=len(pred & truth); fp=len(pred-truth); fn=len(truth-pred)
    p=tp/(tp+fp) if tp+fp else 0
    r=tp/(tp+fn) if tp+fn else 0
    f=2*p*r/(p+r) if p+r else 0
    return {"tp":tp,"fp":fp,"fn":fn,"precision":p,"recall":r,"f1":f}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--access-analyzer-policy", required=True)
    ap.add_argument("--workload", required=True)
    args=ap.parse_args()
    aa=json.loads(Path(args.access_analyzer_policy).read_text(encoding="utf-8"))
    w=json.loads(Path(args.workload).read_text(encoding="utf-8"))
    pred=actions_from_policy(aa)
    truth=set(w["ground_truth_required_actions"])
    result=score(pred,truth)
    result["access_analyzer_actions"]=sorted(pred)
    result["ground_truth_actions"]=sorted(truth)
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    main()
