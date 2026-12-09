# Deploying on AWS

Two stacks, each with its own local state file:

| Stack | Contains | Lifetime |
|---|---|---|
| `foundation/` | VPC, subnets, RDS PostgreSQL, Valkey cache (ElastiCache), HMAC key | Created in advance, kept between sessions |
| `app/` | Load balancer, 2 instances (Auto Scaling Group), S3 code bucket, IAM role, logs, dashboard, alarms | Created for a session, destroyed after it |

The commands below run from the repository root and assume the default region
(`eu-north-1`, the AWS project's region) and name (`phishing-detector`).

## Prerequisites

- Terraform 1.10 or newer, AWS CLI v2.
- Optional, for shells from your terminal: the
  [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html).
- A dedicated IAM user or role for Terraform, **never the root account**. For
  this demo it has `AdministratorAccess` and MFA on its console sign-in.
- Sign it in with `aws configure` (or `aws configure sso`), then check who you are.
  The ARN must not end in `:root`:

```bash
aws sts get-caller-identity
```

- The CLI's default region must be the one you deploy to. Otherwise the commands
  below look in the wrong place, and an empty answer does not mean anything:

```bash
aws configure set region eu-north-1
```

- A budget alert: Billing console, Budgets, with thresholds at $20 and $50.

## Deploy

Foundation first (once, about 15 minutes; RDS and the cache are created in parallel):

```bash
terraform -chdir=terraform/foundation init
```

```bash
terraform -chdir=terraform/foundation apply
```

An existing foundation must be applied again (to create the cache and its outputs)
before the next `app` apply, otherwise the app plan fails with "Unsupported attribute".

Apply the foundation again before the app if it was created earlier: it now
also creates the login password and its outputs.

Then the app (about 15-20 minutes: CloudFront adds roughly 5-15 minutes to
apply and to destroy). The site is open to anyone with the password, so there
is nothing to configure. The load balancer answers only CloudFront.

```bash
terraform -chdir=terraform/app init
```

```bash
terraform -chdir=terraform/app apply
```

If you stopped RDS earlier, start it and wait for `available` before applying
the app. The app does not start without the database.

```bash
aws rds start-db-instance --db-instance-identifier phishing-detector-db
```

```bash
aws rds wait db-instance-available --db-instance-identifier phishing-detector-db
```

### What to expect while the instances boot

Each instance installs Python, downloads the code and installs the packages.
For 2-4 minutes after `apply` finishes, the URL answers **502 or 503** and the
unhealthy-hosts alarm may fire once. Then:

```bash
curl "$(terraform -chdir=terraform/app output -raw site_url)/health"
```

`{"status":"ok"}` means it is up. Open `site_url` in a browser and log in as
`admin` with the password from:

```bash
terraform -chdir=terraform/foundation output -raw app_password
```

### Deploying a code change

Run `apply` on the app stack again. The new code changes the launch template,
and the Auto Scaling Group replaces the instances one at a time (about 15
minutes for both, with no downtime). Do this only while **both instances are
healthy**: the old zip is removed, so an instance still booting from it would fail.

```bash
aws autoscaling describe-instance-refreshes --auto-scaling-group-name phishing-detector-asg --max-records 1
```

A file added to the app must also be added to `app_files` in `app/storage.tf`.

## Look inside

**Dashboard** (health, CPU, memory, disk, requests, errors, latency, RDS, cache, alarms, logs):

```bash
terraform -chdir=terraform/app output -raw dashboard_url
```

**App logs** (one stream per instance, kept 7 days):

```bash
aws logs tail /phishing-detector/app --follow
```

**A shell on an instance** (no SSH). In the console: EC2, select the instance,
Connect, Session Manager. Or from the terminal:

```bash
aws ec2 describe-instances --filters Name=tag:Project,Values=phishing-detector Name=instance-state-name,Values=running --query 'Reservations[].Instances[].InstanceId' --output text
```

```bash
aws ssm start-session --target <instance-id>
```

On the instance:

```bash
sudo systemctl status phishing-detector
```

```bash
sudo tail -n 50 /var/log/phishing-detector/app.log
```

```bash
sudo cat /var/log/cloud-init-output.log
```

The last one is the boot script's output: start there if an instance never
becomes healthy.

Run the command-line scanner against the deployed code:

```bash
printf 'From: security@paypa1.com\nSubject: Urgent: verify your account\n\nSign in now: http://185.1.2.3/login\n' > /tmp/test.eml
```

```bash
/opt/phishing-detector/venv/bin/python /opt/phishing-detector/detector.py /tmp/test.eml
```

## Showing failure and recovery

- **Terminate an instance** (EC2 console). The site keeps working on the other
  one, `HealthyHostCount` drops to 1, and a replacement is launched.
- **Break the app** to see the unhealthy-hosts alarm: on one instance run
  `sudo systemctl stop phishing-detector`. It is marked unhealthy within about
  30 seconds and replaced. (An instance younger than 5 minutes is replaced only
  once that grace period ends.)

## If the app answers "The database is unavailable"

- Is RDS running?
- RDS changes its password every 7 days, and the app reads it only at startup.
  Restart the service on each instance (`sudo systemctl restart phishing-detector`).

Before a demo, check that the next change is not about to happen:

```bash
aws secretsmanager list-secrets --query 'SecretList[].[Name,NextRotationDate]' --output text
```

## Rehearse before the demo

Do one full run (both stacks, a code change, destroy) a few days early. A new
AWS account can have limits that only show up on the first `apply`, such as not
being allowed to create a load balancer yet, and AWS Support needs time.

## Destroy

**App first, then foundation.** The app stack reads the foundation's state and
uses its network.

```bash
terraform -chdir=terraform/app destroy
```

```bash
terraform -chdir=terraform/foundation destroy
```

Destroying the foundation deletes the database and all scans, with no snapshot.

### Check that nothing is left

Each of these should print nothing, or an empty list:

```bash
terraform -chdir=terraform/app state list
```

```bash
terraform -chdir=terraform/foundation state list
```

```bash
aws ec2 describe-instances --filters Name=tag:Project,Values=phishing-detector Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId'
```

```bash
aws ec2 describe-volumes --query 'Volumes[].VolumeId'
```

```bash
aws elbv2 describe-load-balancers --query 'LoadBalancers[].LoadBalancerName'
```

```bash
aws rds describe-db-instances --query 'DBInstances[].DBInstanceIdentifier'
```

```bash
aws elasticache describe-replication-groups --query 'ReplicationGroups[].ReplicationGroupId'
```

```bash
aws rds describe-db-snapshots --query 'DBSnapshots[].DBSnapshotIdentifier'
```

```bash
aws secretsmanager list-secrets --query 'SecretList[].Name'
```

```bash
aws ssm describe-parameters --query 'Parameters[].Name'
```

```bash
aws s3 ls
```

```bash
aws logs describe-log-groups --log-group-name-prefix /phishing-detector --query 'logGroups[].logGroupName'
```

```bash
aws ec2 describe-vpcs --filters Name=tag:Project,Values=phishing-detector --query 'Vpcs[].VpcId'
```

## Cost

Everything running is roughly **$2.35 a day** (load balancer, instances, RDS,
the cache, public IPv4 addresses). To keep the free-plan credit:

- Destroy the app stack after every session.
- Stop RDS between sessions. AWS **starts it again by itself after 7 days**.
  A stopped database still costs a little (storage and its secret).

```bash
aws rds stop-db-instance --db-instance-identifier phishing-detector-db
```

- The cache (~$0.35 a day) **cannot be stopped**. It costs that much for as
  long as the foundation exists.
- Destroy the foundation too once the project is over.

## Keep safe

`terraform.tfstate` files stay on your machine and are gitignored. The
foundation's state contains the HMAC key. Do not delete a state file while its
resources exist: Terraform would lose track of them.
