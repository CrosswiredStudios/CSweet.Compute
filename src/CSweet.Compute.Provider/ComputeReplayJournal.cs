using System.Security.Principal;
using System.Text.Json;
using CSweet.Compute.Contracts;
using CSweet.Domain.Compute;

namespace CSweet.Compute.Runtime;

public enum ComputeJournalDecision { Execute, Observe }

/// <summary>
/// Extracted from the PoC's durable-state mechanism. A provider must hold this journal lock
/// across its awaited effect, including termination of any helper process. Uncertain effects
/// are never blindly repeated. The installer initializes history; runtime reads never reset it.
/// </summary>
public sealed partial class ComputeReplayJournal
{
    private readonly string directory;
    private readonly ComputeProviderEnrollment enrollment;
    private readonly TimeProvider clock;
    private readonly ComputeProviderCapacity capacity;
    private readonly Action<string> verifyProtectedPath;
    private const int MaximumBytes = 128 * 1024 * 1024;

    public ComputeReplayJournal(string directory, ComputeProviderEnrollment enrollment, ComputeProviderCapacity capacity, TimeProvider clock)
        : this(directory, enrollment, capacity, clock, OperatingSystem.IsMacOS() ? MacComputeProtectedPaths.Verify : WindowsComputeProtectedPaths.Verify) { }

    /// <summary>Opens a protected journal whose state may also be owned by the named Windows service.</summary>
    public static ComputeReplayJournal OpenForWindowsService(string directory, ComputeProviderEnrollment enrollment,
        ComputeProviderCapacity capacity, TimeProvider clock, string serviceName)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var service = new NTAccount("NT SERVICE", serviceName);
        var owner = (SecurityIdentifier)service.Translate(typeof(SecurityIdentifier));
        return new ComputeReplayJournal(directory, enrollment, capacity, clock, path => WindowsComputeProtectedPaths.Verify(path, owner));
    }

    // Tests exercise transaction mechanics in ordinary temporary directories; production uses
    // the public constructor's owner/ACL/link checks. Other platforms need their own protection.
    internal ComputeReplayJournal(string directory, ComputeProviderEnrollment enrollment, ComputeProviderCapacity capacity, TimeProvider clock, Action<string> protection)
    {
        if (!Path.IsPathFullyQualified(directory)) throw new ArgumentException("An absolute protected journal directory is required.");
        if (!capacity.IsValid) throw new ArgumentException("Valid allocatable provider capacity is required.");
        this.directory = Path.GetFullPath(directory); this.enrollment = enrollment; this.capacity = capacity; this.clock = clock;
        verifyProtectedPath = protection;
        verifyProtectedPath(this.directory);
    }

    public Task InitializeAsync(CancellationToken token) => InitializeAsync(null, token);

    /// <summary>Recovers running capacity from pre-upgrade stop records using trusted, exact-instance inventory.</summary>
    public async Task InitializeAsync(Func<Guid, string, CancellationToken, Task<bool>>? confirmStopped, CancellationToken token)
    {
        await using var held = await LockAsync(token);
        if (File.Exists(StatePath))
        {
            var state = await ReadAsync(token);
            if (enrollment.SharedOffice && state.OrganizationId != Guid.Empty)
            {
                // Stamp legacy environment ownership before switching the shared journal format.
                foreach (var environment in state.Environments.Values)
                    environment.OrganizationId = state.OrganizationId;
                state.OrganizationId = Guid.Empty;
                await WriteAsync(state, token);
            }
            if (confirmStopped == null) return;
            var changed = false;
            foreach (var (id, environment) in state.Environments)
            {
                if (environment.Stopped.HasValue || environment.TeardownConfirmed || environment.Reservation == null ||
                    environment.ResourceId is not { } resource ||
                    !environment.Operations.TryGetValue(environment.CurrentOperationId, out var latest) ||
                    latest.Action != InfrastructureActions.Stop || !latest.ExecutionClaimed) continue;
                // Older journal versions discarded acknowledged observations. Only current physical proof frees capacity.
                if (await confirmStopped(id, resource, token))
                {
                    environment.Stopped = true;
                    changed = true;
                }
            }
            if (changed) await WriteAsync(state, token);
            return;
        }
        // A missing state file in a previously initialized directory is not a fresh install.
        if (Directory.EnumerateFileSystemEntries(directory).Any(x => Path.GetFileName(x) != "journal.lock"))
            throw new InvalidDataException("Compute history is missing; initialization cannot discard prior state.");
        await WriteAsync(new JournalState { NodeId = enrollment.NodeId, OrganizationId = enrollment.SharedOffice ? Guid.Empty : enrollment.OrganizationId, ProviderId = enrollment.ProviderId }, token);
        var marker = Path.Combine(directory, "initialized");
        await using var stream = new FileStream(marker, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
        await stream.WriteAsync(new byte[] { 1 }, token); stream.Flush(true);
    }

    /// <summary>Rebinds an unused provider journal after an owner-authorized control-plane reset.
    /// Existing physical authority or pending evidence is never carried across organizations.</summary>
    public async Task RebindEmptyEnrollmentAsync(ComputeProviderEnrollment replacement, CancellationToken token)
    {
        ValidateRebind(replacement);
        await using var held = await LockAsync(token);
        var state = await ReadAsync(token);
        if (state.Environments.Count != 0 || state.ResultOutbox.Count != 0 || state.MaintenanceOutbox.Count != 0)
            throw new InvalidOperationException("Provider recovery cannot rebind non-empty compute history.");
        state.OrganizationId = replacement.OrganizationId;
        await WriteAsync(state, token);
    }

    /// <summary>Retires an obsolete organization's ephemeral physical resources, archives its
    /// final journal, and starts an empty journal for an owner-authorized enrollment recovery.</summary>
    public async Task RebindRetiredEnrollmentAsync(ComputeProviderEnrollment replacement,
        Func<ComputePhysicalReservation, CancellationToken, Task<bool>> retire, CancellationToken token)
    {
        ValidateRebind(replacement);
        ArgumentNullException.ThrowIfNull(retire);
        await using var held = await LockAsync(token);
        var state = await ReadAsync(token);
        if (state.ResultOutbox.Count != 0 || state.MaintenanceOutbox.Count != 0)
            throw new InvalidOperationException("Provider recovery cannot discard pending compute evidence.");

        var pending = state.Environments.Where(x => !x.Value.TeardownConfirmed).ToArray();
        if (pending.Any(x => x.Value.Reservation is null ||
                x.Value.Reservation.Persistence != ComputePersistence.Ephemeral))
            throw new InvalidOperationException("Provider recovery cannot retire unconfirmed persistent or unreserved compute history.");
        foreach (var row in pending)
        {
            var environment = row.Value;
            var lease = environment.Reservation!;
            var reservation = new ComputePhysicalReservation(row.Key, environment.InstallationId,
                environment.SpecificationDigest, lease.Resources, lease.Persistence, lease.LeaseExpiresAt,
                environment.Generation, environment.CurrentOperationId, environment.DestroyRequested,
                environment.ResourceId, lease.LeaseExpired);
            if (!await retire(reservation, token))
                throw new InvalidOperationException("Provider recovery could not confirm retired compute teardown.");
            environment.DestroyRequested = true;
            environment.TeardownConfirmed = true;
            lease.LeaseExpired = true;
            lease.LastConfirmedAt = clock.GetUtcNow();
            // Physical mutation may already have completed even if caller cancellation arrives.
            await WriteAsync(state, CancellationToken.None);
        }

        await ArchiveAsync(state, CancellationToken.None);
        await WriteAsync(new JournalState
        {
            NodeId = replacement.NodeId,
            OrganizationId = replacement.OrganizationId,
            ProviderId = replacement.ProviderId
        }, CancellationToken.None);
    }

    private void ValidateRebind(ComputeProviderEnrollment replacement)
    {
        if (enrollment.SharedOffice || replacement.SharedOffice || replacement.OrganizationId == Guid.Empty ||
            replacement.NodeId != enrollment.NodeId || replacement.ProviderId != enrollment.ProviderId)
            throw new UnauthorizedAccessException("Reassignment requires single-business enrollments on the same provider.");
    }

    public Task<T> RunAsync<T>(VerifiedComputeDispatch dispatch,
        Func<ComputeJournalDecision, CancellationToken, Task<T>> effect, CancellationToken token) =>
        RunPhysicalAsync(dispatch, async (decision, resourceId, cancellation) =>
            new ComputePhysicalOutcome<T>(await effect(decision, cancellation), resourceId), token);

    /// <summary>The backend receives the protected resource identity; newly discovered identity is persisted before returning.</summary>
    public Task<T> RunPhysicalAsync<T>(VerifiedComputeDispatch dispatch,
        Func<ComputeJournalDecision, string?, CancellationToken, Task<ComputePhysicalOutcome<T>>> effect, CancellationToken token) =>
        RunPhysicalAsync(dispatch, (decision, resource, _, ct) => effect(decision, resource, ct), token);

    public async Task<T> RunPhysicalAsync<T>(VerifiedComputeDispatch dispatch,
        Func<ComputeJournalDecision, string?, Action<long>, CancellationToken, Task<ComputePhysicalOutcome<T>>> effect, CancellationToken token)
    {
        await using var held = await LockAsync(token);
        var claim = dispatch.Authorization;
        if (claim.ExpiresAt <= clock.GetUtcNow() || claim.NodeId != enrollment.NodeId || !enrollment.AcceptsBusiness(claim.OrganizationId) ||
            claim.ProviderId != enrollment.ProviderId) throw new UnauthorizedAccessException("The dispatch expired or belongs to another provider.");
        var state = await ReadAsync(token);
        if (!state.Environments.TryGetValue(claim.EnvironmentId, out var environment))
        {
            state.Environments.Add(claim.EnvironmentId, environment = new()
            {
                OrganizationId = claim.OrganizationId, InstallationId = claim.InstallationId, SpecificationDigest = claim.SpecificationDigest, Stopped = false
            });
        }
        if ((environment.OrganizationId ?? state.OrganizationId) != claim.OrganizationId ||
            environment.InstallationId != claim.InstallationId || environment.SpecificationDigest != claim.SpecificationDigest ||
            claim.Generation < environment.Generation ||
            environment.ResourceId is not null && claim.ResourceId is not null && environment.ResourceId != claim.ResourceId ||
            claim.Generation == environment.Generation && environment.CurrentOperationId != claim.OperationId ||
            environment.DestroyRequested && claim.Action != InfrastructureActions.Destroy && claim.Mode == ComputeDispatchMode.Execute ||
            environment.Reservation is { } lease && (lease.LeaseExpired || lease.LeaseExpiresAt <= clock.GetUtcNow()) &&
            claim.Mode == ComputeDispatchMode.Execute && claim.Action is InfrastructureActions.Provision or InfrastructureActions.Start or InfrastructureActions.Restart or InfrastructureActions.Execute or InfrastructureActions.PublishPort)
            throw new UnauthorizedAccessException("Compute history fences this dispatch.");
        environment.Generation = claim.Generation; environment.CurrentOperationId = claim.OperationId;
        if (claim.Action == InfrastructureActions.Destroy) environment.DestroyRequested = true;
        if (!environment.Operations.TryGetValue(claim.OperationId, out var operation))
            environment.Operations.Add(claim.OperationId, operation = new() { Generation = claim.Generation, Action = claim.Action });
        if (operation.Generation != claim.Generation || operation.Action != claim.Action)
            throw new UnauthorizedAccessException("Compute operation identity has conflicting history.");
        var decision = ComputeJournalDecision.Observe;
        if (claim.Mode == ComputeDispatchMode.Execute && !operation.ExecutionClaimed)
        {
            if (claim.Action == InfrastructureActions.Provision)
            {
                if (environment.Reservation is not null)
                    throw new UnauthorizedAccessException("A physical reservation already exists; reconcile it before recreation.");
                Reserve(state, environment, dispatch);
            }
            else if (claim.Action is InfrastructureActions.Start or InfrastructureActions.Restart)
            {
                if (environment.Reservation is null || environment.ResourceId is null)
                    throw new UnauthorizedAccessException("Activation requires protected capacity and resource identity history.");
                RequireRoom(state, environment, environment.Reservation.Resources);
                environment.Stopped = false;
            }
            operation.ExecutionClaimed = true; operation.TemplateDigest = claim.TemplateDigest;
            decision = ComputeJournalDecision.Execute;
        }
        else if (claim.Mode == ComputeDispatchMode.Execute && operation.TemplateDigest != claim.TemplateDigest)
            throw new UnauthorizedAccessException("Compute operation template conflicts with execution history.");
        // Persist the fence and receipt before any hypervisor effect. Failure after this write
        // must lead to observation/inventory reconciliation, not another execution claim.
        await WriteAsync(state, token);
        var admittedAt = clock.GetUtcNow();
        if (claim.ExpiresAt <= admittedAt) throw new UnauthorizedAccessException("The dispatch expired while recording its fence.");
        var executionDeadline = claim.ExpiresAt;
        var restoring = decision == ComputeJournalDecision.Execute && claim.Action == InfrastructureActions.Execute && dispatch.Workload?.NodeDependencies is not null;
        if (restoring)
        {
            // The one-minute signature window admits this exact managed workload; it is not its setup budget.
            // Derive the bounded setup deadline only from signed terms, never beyond any grant or VM lease.
            // Normal commands and observation-only recovery retain their existing short deadline.
            executionDeadline = claim.EnvironmentLeaseExpiresAt;
            foreach (var grant in claim.Grants) if (executionDeadline > grant.ExpiresAt) executionDeadline = grant.ExpiresAt;
        }
        if (claim.Action == InfrastructureActions.Execute && dispatch.Workload?.BuildArchive is not null)
        {
            executionDeadline = claim.IssuedAt.AddMinutes(2);
            if (executionDeadline > claim.EnvironmentLeaseExpiresAt) executionDeadline = claim.EnvironmentLeaseExpiresAt;
            foreach (var grant in claim.Grants) if (executionDeadline > grant.ExpiresAt) executionDeadline = grant.ExpiresAt;
        }
        var remaining = executionDeadline - admittedAt;
        if (remaining <= TimeSpan.Zero) throw new UnauthorizedAccessException("The compute execution window expired.");
        var idle = TimeSpan.FromMinutes(7);
        var firstWindow = restoring ? claim.IssuedAt + idle - admittedAt : remaining;
        if (firstWindow <= TimeSpan.Zero) throw new UnauthorizedAccessException("The restore admission window expired.");
        using var deadline = new CancellationTokenSource(firstWindow < remaining ? firstWindow : remaining, clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, deadline.Token);
        linked.Token.ThrowIfCancellationRequested();
        long highWater = 0;
        var expiresAt = admittedAt + (firstWindow < remaining ? firstWindow : remaining);
        void RecordProgress(long verifiedBytes)
        {
            if (!restoring || verifiedBytes <= highWater || verifiedBytes > ComputeNodeDependencies.MaximumTotalBytes) return;
            linked.Token.ThrowIfCancellationRequested();
            var now = clock.GetUtcNow();
            if (now >= expiresAt) throw new OperationCanceledException("Restore progress arrived after expiry.");
            highWater = verifiedBytes;
            expiresAt = now + idle < executionDeadline ? now + idle : executionDeadline;
            deadline.CancelAfter(expiresAt - now);
        }
        var outcome = await effect(decision, environment.ResourceId, RecordProgress, linked.Token);
        if (outcome.ResourceId is { } resourceId)
        {
            if (!ValidResourceId(resourceId) || environment.Reservation is null ||
                environment.ResourceId is not null && environment.ResourceId != resourceId)
                throw new InvalidDataException("The physical result conflicts with protected resource ownership.");
            environment.ResourceId = resourceId;
        }
        if (outcome.Observation is { } observation)
            StageResult(state, environment, operation, claim, observation);
        // Preserve completed physical evidence even after cancellation. Identity, sequence and outbox
        // commit together; a failed write leaves the pre-effect claim for observation-only recovery.
        if (outcome.ResourceId is not null || outcome.Observation is not null)
            await WriteAsync(state, CancellationToken.None);
        return outcome.Result;
    }

    /// <summary>Bounded recovery discovery for privileged lease/orphan reconciliation, never agent access.</summary>
    public async Task<IReadOnlyList<ComputePhysicalReservation>> ListReservationsAsync(Guid? afterEnvironmentId,
        int limit, CancellationToken token)
    {
        if (limit is < 1 or > 100) throw new ArgumentOutOfRangeException(nameof(limit));
        await using var held = await LockAsync(token);
        var state = await ReadAsync(token);
        return state.Environments.Where(x => x.Value.Reservation is not null &&
                (!afterEnvironmentId.HasValue || x.Key.CompareTo(afterEnvironmentId.Value) > 0))
            .OrderBy(x => x.Key).Take(limit).Select(x => new ComputePhysicalReservation(x.Key,
                x.Value.InstallationId, x.Value.SpecificationDigest, x.Value.Reservation!.Resources,
                x.Value.Reservation.Persistence, x.Value.Reservation.LeaseExpiresAt, x.Value.Generation,
                x.Value.CurrentOperationId, x.Value.DestroyRequested, x.Value.ResourceId, x.Value.Reservation.LeaseExpired)).ToArray();
    }

    /// <summary>Local expiry authority comes only from persisted provisioning terms, never a new agent request.</summary>
    public async Task<bool> EnforceExpiredLeaseAsync(Guid environmentId,
        Func<ComputeLeaseEnforcement, CancellationToken, Task<ComputePhysicalOutcome<bool>>> effect, CancellationToken token,
        Func<ComputeLeaseEnforcement, CancellationToken, Task<bool>>? observeConfirmed = null)
    {
        await using var held = await LockAsync(token);
        var state = await ReadAsync(token);
        if (!state.Environments.TryGetValue(environmentId, out var environment) || environment.Reservation is not { } lease ||
            !lease.LeaseExpired && lease.LeaseExpiresAt > clock.GetUtcNow()) return false;
        var action = lease.Persistence == ComputePersistence.Persistent ? InfrastructureActions.Stop : InfrastructureActions.Destroy;
        var authority = new ComputeLeaseEnforcement(enrollment.NodeId, environment.OrganizationId ?? state.OrganizationId, enrollment.ProviderId,
            environmentId, environment.InstallationId, environment.Generation, environment.ResourceId, action, lease.LeaseExpiresAt);
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2), clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, timeout.Token);
        // A previous confirmation is only a hint. Re-read exact-owned physical state under the same
        // journal lock before skipping a redundant mutation. Read failure is never proof of absence.
        if (lease.LeaseExpired && lease.LastConfirmedAt is not null && observeConfirmed is not null &&
            await observeConfirmed(authority, linked.Token)) return false;
        lease.LeaseExpired = true;
        lease.LastConfirmedAt = null;
        lease.EnforcementAttempts = checked(lease.EnforcementAttempts + 1);
        lease.LastEnforcementAt = clock.GetUtcNow();
        if (action == InfrastructureActions.Destroy) environment.DestroyRequested = true;
        StageMaintenance(state, environmentId, environment, action, ComputeMaintenancePhase.Requested, false, null);
        // This fence and its audit event precede cleanup and survive helper failure or clock rollback.
        await WriteAsync(state, token);
        ComputePhysicalOutcome<bool> outcome;
        try
        {
            outcome = await effect(authority, linked.Token);
            if (outcome.ResourceId is { } resourceId)
            {
                if (!ValidResourceId(resourceId) || environment.ResourceId is not null && environment.ResourceId != resourceId)
                    throw new InvalidDataException("Lease cleanup returned conflicting physical ownership.");
                environment.ResourceId = resourceId;
            }
        }
        catch
        {
            StageMaintenance(state, environmentId, environment, action, ComputeMaintenancePhase.Failed, false, "lease-cleanup-uncertain");
            await WriteAsync(state, CancellationToken.None);
            throw;
        }
        if (outcome.Result)
        {
            lease.LastConfirmedAt = clock.GetUtcNow();
            if (action == InfrastructureActions.Stop) environment.Stopped = true;
        }
        StageMaintenance(state, environmentId, environment, action, ComputeMaintenancePhase.Observed, outcome.Result, null);
        // A failed result write leaves the original request pending; it is not proof that cleanup failed.
        // Retained disks stay reserved until teardown evidence arrives.
        await WriteAsync(state, CancellationToken.None);
        return true;
    }

    public async Task<IReadOnlyList<ComputeMaintenanceOutboxEntry>> ListMaintenanceEventsAsync(int limit, CancellationToken token)
    {
        if (limit is < 1 or > 100) throw new ArgumentOutOfRangeException(nameof(limit));
        await using var held = await LockAsync(token);
        var state = await ReadAsync(token);
        return state.MaintenanceOutbox.Values.OrderBy(x => x.OccurredAt).ThenBy(x => x.Id).Take(limit).ToArray();
    }

    public async Task<bool> AcknowledgeMaintenanceEventAsync(Guid eventId, string expectedDigest, CancellationToken token)
    {
        await using var held = await LockAsync(token);
        var state = await ReadAsync(token);
        if (!state.MaintenanceOutbox.TryGetValue(eventId, out var row)) return false;
        if (row.Digest != expectedDigest) throw new InvalidDataException("Maintenance acknowledgement does not match queued evidence.");
        state.MaintenanceOutbox.Remove(eventId);
        await WriteAsync(state, token);
        return true;
    }

    private void StageMaintenance(JournalState state, Guid environmentId, EnvironmentHistory environment, string action,
        ComputeMaintenancePhase phase, bool confirmed, string? failureCode)
    {
        var lease = environment.Reservation!;
        var evidence = new ComputeMaintenanceEvent(Guid.NewGuid(), enrollment.NodeId, environment.OrganizationId ?? state.OrganizationId, enrollment.ProviderId,
            environmentId, environment.InstallationId, lease.ProvisionOperationId, environment.Generation, environment.SpecificationDigest,
            environment.ResourceId, lease.Persistence, lease.LeaseExpiresAt, action, lease.EnforcementAttempts, phase, confirmed,
            failureCode, lease.ProvisionGrants, clock.GetUtcNow());
        var json = JsonSerializer.Serialize(evidence, ComputeProtocol.Json);
        state.MaintenanceOutbox.Add(evidence.EventId, new(evidence.EventId, evidence.OccurredAt, json, ComputeProtocol.Digest(json)));
    }

    private void Reserve(JournalState state, EnvironmentHistory environment, VerifiedComputeDispatch dispatch)
    {
        var requested = dispatch.Specification.Resources;
        RequireRoom(state, environment, requested);
        environment.Reservation = new()
        {
            Resources = requested, Persistence = dispatch.Specification.Persistence,
            LeaseExpiresAt = dispatch.Authorization.EnvironmentLeaseExpiresAt,
            ProvisionOperationId = dispatch.Authorization.OperationId, ProvisionGrants = dispatch.Authorization.Grants.ToArray()
        };
    }

    private void RequireRoom(JournalState state, EnvironmentHistory environment, ComputeResources requested)
    {
        var held = state.Environments.Values.Where(x => x != environment && x.Reservation != null && !x.TeardownConfirmed).ToArray();
        var running = held.Where(x => x.Stopped != true).Select(x => x.Reservation!.Resources).ToArray();
        if (!requested.Fits(capacity.Resources) || running.Length >= capacity.MaximumEnvironments ||
            running.Sum(x => (decimal)x.CpuCount) + requested.CpuCount > capacity.Resources.CpuCount ||
            running.Sum(x => (decimal)x.MemoryMiB) + requested.MemoryMiB > capacity.Resources.MemoryMiB ||
            running.Sum(x => (decimal)x.GpuCount) + requested.GpuCount > capacity.Resources.GpuCount ||
            held.Sum(x => (decimal)x.Reservation!.Resources.DiskMiB) + requested.DiskMiB > capacity.Resources.DiskMiB)
            throw new InvalidOperationException("The provider has insufficient unreserved capacity.");
    }

    private static bool ValidResourceId(string value) => value.Length is > 0 and <= 256 && !value.Any(char.IsControl);

    private string StatePath => Path.Combine(directory, "journal.json");

    private async Task<FileStream> LockAsync(CancellationToken token)
    {
        verifyProtectedPath(directory);
        var path = Path.Combine(directory, "journal.lock");
        while (true)
        {
            token.ThrowIfCancellationRequested();
            if (File.Exists(path)) verifyProtectedPath(path);
            try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            // The owner holds this lock across provisioning/guest execution. Contention is
            // expected for the entire effect, not evidence of damaged history. The caller's
            // cancellation bounds the wait; actual filesystem failures still fail closed.
            catch (IOException error) when (IsLockContention(error)) { await Task.Delay(25, token); }
        }
    }

    private static bool IsLockContention(IOException error) =>
        (error.HResult & 0xffff) is 32 or 33 ||
        !OperatingSystem.IsWindows() && (error.HResult & 0xffff) == 11 ||
        OperatingSystem.IsMacOS() && (error.HResult & 0xffff) == 35; // Darwin EWOULDBLOCK

    private async Task<JournalState> ReadAsync(CancellationToken token)
    {
        verifyProtectedPath(StatePath);
        if (!File.Exists(StatePath) || new FileInfo(StatePath).Length > MaximumBytes)
            throw new InvalidDataException("Protected compute history is missing or oversized; refusing to reset it.");
        var envelope = JsonSerializer.Deserialize<JournalEnvelope>(await File.ReadAllTextAsync(StatePath, token), ComputeProtocol.Json)
            ?? throw new InvalidDataException("Protected compute history is corrupt.");
        if ((envelope.Version != 4 && !(enrollment.SharedOffice && envelope.Version == 5)) ||
            envelope.StateJson is null || envelope.Digest != ComputeProtocol.Digest(envelope.StateJson))
            throw new InvalidDataException("Protected compute history failed integrity validation.");
        var state = JsonSerializer.Deserialize<JournalState>(envelope.StateJson, ComputeProtocol.Json);
        if (state is null || state.NodeId != enrollment.NodeId ||
            (envelope.Version == 5 ? state.OrganizationId != Guid.Empty : state.OrganizationId != enrollment.OrganizationId) ||
            state.ProviderId != enrollment.ProviderId || state.Environments is null || state.MaintenanceOutbox is null || state.ResultOutbox is null)
            throw new InvalidDataException("Protected compute history belongs to another enrollment or is invalid.");
        foreach (var environment in state.Environments.Values)
        {
            if (environment is null || !enrollment.AcceptsBusiness(environment.OrganizationId ?? state.OrganizationId) ||
                (state.OrganizationId != Guid.Empty && environment.OrganizationId.HasValue && environment.OrganizationId != state.OrganizationId) ||
                environment.Operations is null ||
                environment.ResourceId is { } resourceId && (!ValidResourceId(resourceId) || environment.Reservation is null) ||
                environment.Reservation is { } reservation && (reservation.Resources is not { IsValid: true } ||
                    !Enum.IsDefined(reservation.Persistence) || reservation.LeaseExpiresAt == default || reservation.ProvisionOperationId == Guid.Empty ||
                    reservation.ProvisionGrants is not { Count: > 0 and <= 16 }) ||
                environment.Reservation is null && environment.Operations.Values.Any(x => x.ExecutionClaimed && x.Action == InfrastructureActions.Provision))
                throw new InvalidDataException("Protected compute reservation history is invalid.");
        }
        foreach (var row in state.MaintenanceOutbox)
            if (row.Value is null || row.Key != row.Value.Id || row.Value.EventJson is not { Length: > 0 and <= 32768 } ||
                row.Value.Digest != ComputeProtocol.Digest(row.Value.EventJson))
                throw new InvalidDataException("Protected maintenance outbox is invalid.");
        ValidateResultOutbox(state);
        return state;
    }

    private async Task WriteAsync(JournalState state, CancellationToken token)
    {
        verifyProtectedPath(directory);
        if (File.Exists(StatePath)) verifyProtectedPath(StatePath);
        var json = JsonSerializer.Serialize(state, ComputeProtocol.Json);
        var envelope = new JournalEnvelope(enrollment.SharedOffice && state.OrganizationId == Guid.Empty ? 5 : 4, json, ComputeProtocol.Digest(json));
        var temporary = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            await using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                await JsonSerializer.SerializeAsync(stream, envelope, ComputeProtocol.Json, token);
                if (stream.Length > MaximumBytes) throw new InvalidDataException("The compute journal exceeds its storage budget.");
                await stream.FlushAsync(token); stream.Flush(true);
            }
            await CommitFileAsync(temporary, StatePath, overwrite: true, token);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private async Task ArchiveAsync(JournalState state, CancellationToken token)
    {
        var json = JsonSerializer.Serialize(state, ComputeProtocol.Json);
        var envelope = new JournalEnvelope(4, json, ComputeProtocol.Digest(json));
        var archive = Path.Combine(directory, $"retired-{state.OrganizationId:N}.json");
        if (File.Exists(archive))
        {
            verifyProtectedPath(archive);
            return;
        }
        var temporary = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            await using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, 4096, FileOptions.WriteThrough))
            {
                await JsonSerializer.SerializeAsync(stream, envelope, ComputeProtocol.Json, token);
                if (stream.Length > MaximumBytes) throw new InvalidDataException("The compute journal archive exceeds its storage budget.");
                await stream.FlushAsync(token); stream.Flush(true);
            }
            await CommitFileAsync(temporary, archive, overwrite: false, token);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private async Task CommitFileAsync(string temporary, string destination, bool overwrite, CancellationToken token)
    {
        // Windows scanners/readers can briefly deny rename/delete access after a write.
        // Retry only the atomic rename while retaining the journal lock and durable bytes;
        // never rerun an effect or remove the previous journal to make replacement succeed.
        for (var attempt = 0; ; attempt++)
        {
            token.ThrowIfCancellationRequested();
            verifyProtectedPath(directory);
            verifyProtectedPath(temporary);
            if (File.Exists(destination)) verifyProtectedPath(destination);
            try { File.Move(temporary, destination, overwrite); return; }
            catch (Exception error) when (attempt < 20 && OperatingSystem.IsWindows() &&
                error is IOException or UnauthorizedAccessException && (error.HResult & 0xffff) is 5 or 32 or 33)
            {
                await Task.Delay(50, token);
            }
        }
    }

    private sealed record JournalEnvelope(int Version, string StateJson, string Digest);
    private sealed class JournalState
    {
        public Guid NodeId { get; set; }
        public Guid OrganizationId { get; set; }
        public string ProviderId { get; set; } = "";
        public Dictionary<Guid, EnvironmentHistory> Environments { get; set; } = [];
        public Dictionary<Guid, ComputeResultOutboxEntry> ResultOutbox { get; set; } = [];
        public Dictionary<Guid, ComputeMaintenanceOutboxEntry> MaintenanceOutbox { get; set; } = [];
    }
    private sealed class EnvironmentHistory
    {
        public Guid? OrganizationId { get; set; }
        public Guid InstallationId { get; set; }
        public string SpecificationDigest { get; set; } = "";
        public long Generation { get; set; }
        public Guid CurrentOperationId { get; set; }
        public bool DestroyRequested { get; set; }
        public bool TeardownConfirmed { get; set; }
        public bool? Stopped { get; set; }
        public Dictionary<Guid, OperationHistory> Operations { get; set; } = [];
        public ReservationHistory? Reservation { get; set; }
        public string? ResourceId { get; set; }
    }
    private sealed class ReservationHistory
    {
        public ComputeResources Resources { get; set; } = null!;
        public Guid ProvisionOperationId { get; set; }
        public IReadOnlyList<ComputeActionAuthorization> ProvisionGrants { get; set; } = [];
        public ComputePersistence Persistence { get; set; }
        public DateTimeOffset LeaseExpiresAt { get; set; }
        public bool LeaseExpired { get; set; }
        public long EnforcementAttempts { get; set; }
        public DateTimeOffset? LastEnforcementAt { get; set; }
        public DateTimeOffset? LastConfirmedAt { get; set; }
    }
    private sealed class OperationHistory
    {
        public long Generation { get; set; }
        public string Action { get; set; } = "";
        public long LastResultSequence { get; set; }
        public bool ExecutionClaimed { get; set; }
        public string? TemplateDigest { get; set; }
    }
}
