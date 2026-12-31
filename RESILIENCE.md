# Observation release qualification

Run these drills from a trusted checkout of the repository on main. The distributed ZIP excludes test harnesses and test data. Each drill creates disposable infrastructure, generates new credentials and uses observation mode. Never provide customer data or deployment secrets to these workflows.

## Worker loss and rejoin

    gh workflow run node.yml --ref main

The hosted Ubuntu job builds both images from the release, creates a private three-node kind cluster and uses the Kubernetes generator. It substitutes local images, a ClusterIP and a shared test directory in place of a provisioned disk. Two workers initially serve the frontend. The test writes and reads a marker, verifies the Docker worker's cluster identity, kills the worker, confirms shutdown and waits for Kubernetes to mark it unknown. Only after fencing does the test mark it out of service. It checks the new pod identity on the other worker, committed data, dispatch state and gateway readiness. On rejoin it verifies gateway placement and continuity of the replacement writer. Cleanup removes the test cluster.

Do not copy this fault injection into a customer cluster. A disconnected node may still own its disk. Require independent power or storage fencing and a tested CSI detach and reattach procedure. Record client outage, acknowledged writes, audit continuity, load balancer behavior and recovery time with the actual storage class and network policy implementation.

## Cross-host recovery

Use Python 3.12 with backend requirements, a local Linux Docker engine or Docker Desktop in Linux container mode, and the authenticated GitHub CLI with workflow dispatch access. Run from the repository root on the receiving machine.

    python scripts/site_drill.py receive

The receiving process keeps a one-use private key in memory. Only the public key goes to the separate hosted Linux source. The source creates an asset, linked alert, encrypted proof, journal entry and 100,000 telemetry rows, runs the verified cold backup and checks the second copy on a separate temporary filesystem. A later record tests the snapshot boundary. The job removes the source deployment and publishes only encrypted synthetic data and wrapped disposable keys for one day. Public repository artifacts are unsuitable for customer backups. Restart the drill if the receiving process exits.

The receiver checks the run identity, commit and wrapped digest. It rejects altered ciphertext, restores the original into an empty volume and starts the packaged services. It checks health, the snapshot boundary, evidence decryption, event count, audit continuity and frozen controls. The destination timer starts after download. For production, use [secondary storage](HOST_HEALTH.md#secondary-storage-on-linux), independent key escrow, immutable retention and a recovery location in an approved failure domain. Measure from incident declaration through traffic cutover and application sign-in. The difference between the last acknowledged write and the last recovered write determines data loss.

## Sustained mixed load

    gh workflow run soak.yml --ref main -f seconds=3600

An isolated HTTPS Compose deployment on Ubuntu uses an administrator and 50 MFA viewers. The job seeds 1,000 assets and 10,000 alerts, checks authenticated and unauthenticated paths, then runs paced reads while writing telemetry and inventory in batches of 100. A workbench reader and journal verification exercise concurrent access. Five-minute windows report call counts and p50, p95 and p99 milliseconds, memory and free disk. The job checks retained events, rejects a competing writer, terminates the writer and verifies recovery, persisted checklist access and disabled dispatch.

These are closed-loop load tests. Slower responses reduce requests per second. Writes exercise the in-container database and inventory code directly. They exclude provider network delays. Agree customer thresholds for concurrent users, ingestion rate, p95 and p99, storage growth, allowable outage and data loss before acceptance. Repeat under production-sized retention, backup overlap and peak bursts on dedicated hardware.
