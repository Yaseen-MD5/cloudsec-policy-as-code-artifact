#!/usr/bin/env python3
"""Offline consistency checks on the retained experiment evidence.

This recounts what is present. It does not certify summary-only corpus totals,
rerun scanners, contact AWS, or prove that a policy is globally least-privilege.
"""
import csv
import json
import re
from collections import Counter
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
DATA=ROOT/'data'

def rows(path):
    with path.open(newline='',encoding='utf-8') as f:
        return list(csv.DictReader(f))

def read(path):return json.loads(path.read_text(encoding='utf-8'))

def actions(policy):
    policy=policy.get('PolicyDocument',policy)
    result=set()
    statements=policy['Statement']
    if isinstance(statements,dict):statements=[statements]
    for statement in statements:
        if statement.get('Effect')!='Allow':continue
        value=statement['Action']
        result.update([value] if isinstance(value,str) else value)
    return result

def main():
    manifest=rows(DATA/'realworld/manifest.csv')
    status=Counter(x['status'] for x in manifest)
    assert len(manifest)==394 and len({x['repo'] for x in manifest})==394
    assert status==Counter(ok=360,failed=34)
    assert all(re.fullmatch(r'[0-9a-f]{40}',x['commit']) for x in manifest if x['status']=='ok')
    failure=Counter()
    for x in manifest:
        if x['status']=='ok':continue
        e=x['error']
        if 'no_terraform_files' in e:failure['no_terraform']+=1
        elif 'Cloning into' in e or 'fatal:' in e:failure['clone']+=1
        else:failure['scanner']+=1
    assert failure==Counter(clone=23,no_terraform=8,scanner=3),failure
    findings=rows(DATA/'terragoat/normalized_findings.csv')
    tool_counts=Counter(x['tool'].lower() for x in findings)
    assert tool_counts==Counter(checkov=215,trivy=115),tool_counts
    edits=rows(DATA/'gold/remediation_log.csv')
    assert len(edits)==9 and all(x['changed']=='yes' for x in edits)
    assert len({x['scenario'] for x in edits})==6
    original=actions(read(DATA/'iam/original_role_policy.json'))
    proposed=actions(read(DATA/'iam/proposed_least_privilege_policy.json'))
    final=actions(read(DATA/'iam/remediated_role_policy.json'))
    analyzer=actions(read(DATA/'iam/access_analyzer_policy.json'))
    workload=read(DATA/'iam/workload_run.json')
    ground=set(workload['ground_truth_required_actions'])
    assert len(original)==20 and proposed==final==analyzer==ground and len(proposed)==6
    events=read(DATA/'iam/cloudtrail_events.json')
    assert len(events)==6 and {e['mappedIamAction'] for e in events}==ground
    assert set(workload['successfully_executed_actions'])==ground
    metrics=read(DATA/'iam/proposed_iam_metrics.json')
    tp,fp,fn=len(proposed&ground),len(proposed-ground),len(ground-proposed)
    assert (tp,fp,fn)==(metrics['tp'],metrics['fp'],metrics['fn'])==(6,0,0)
    reduction=100*(len(original)-len(proposed))/len(original)
    assert reduction==metrics['privilege_reduction_percent']==70
    validation=read(DATA/'iam/functional_validation.json')
    positive=[t for t in validation['tests'] if t['expected']=='allow']
    negative=[t for t in validation['tests'] if t['expected']=='deny']
    assert len(positive)==6 and all(t['observed']=='allow' and t['pass'] for t in positive)
    assert len(negative)==1 and negative[0]['action']=='ec2:DescribeVpcs'
    assert negative[0]['error']=='UnauthorizedOperation' and negative[0]['pass']
    assert validation['all_expected_results_observed']
    print(json.dumps({'manifest':dict(status),'exclusions':dict(failure),
        'terragoat_findings':dict(tool_counts),'gold_changed_edits':len(edits),
        'iam_original_actions':len(original),'iam_final_actions':len(proposed),
        'listed_action_reduction_percent':reduction,'functional_calls':len(validation['tests']),
        'status':'PASS',
        'summary_only':['public-corpus finding and runtime aggregates','Gold before/after scan totals'],
        'semantic_note':'GetCallerIdentity success does not require an explicit permission grant.'},indent=2))

if __name__=='__main__':main()
