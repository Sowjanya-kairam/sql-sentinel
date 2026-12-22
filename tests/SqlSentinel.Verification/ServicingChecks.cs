using System.Text;
using SqlSentinel.Analysis;
using SqlSentinel.Local;

internal static class ServicingChecks
{
    internal static void Verify(BindingResult side, byte[] original, Action<bool, string> check)
    {
        var proof = side.Servicing ?? throw new InvalidDataException();
        check(proof.Qualification == "T05.1" && proof.RequestedSdk == "10.0.115" && proof.EffectiveSdk == "10.0.116" &&
            proof.Runtime == "10.0.16" && proof.MSBuild == "18.0.38.57010" && proof.Reason.Length > 0 &&
            proof.EvidenceSha256 == "bf823b3fac14fc4a9c0f2c02e5147eee29e369fe805808e8ff43a5143088bd13" &&
            proof.BindingSha256 == "adef5af13a28dd505749e326ef8ee96d49c77e2f276572fb0291dc552a3f5cd0",
            side.Role + " explicit servicing and qualification identity");
        check(original.SequenceEqual(Encoding.UTF8.GetBytes(proof.OriginalUtf8)) &&
            TrustedProfile.Digest(original) == proof.OriginalSha256 &&
            proof.EffectiveUtf8 == proof.OriginalUtf8.Replace("10.0.115", "10.0.116", StringComparison.Ordinal) &&
            TrustedProfile.Digest(Encoding.UTF8.GetBytes(proof.EffectiveUtf8)) == proof.EffectiveSha256,
            side.Role + " Git and evaluation configuration provenance");
    }

    internal static async Task Negatives(string repo, Selection old, Selection proposed, Action<bool, string> check)
    {
        old = old with { Solution = "OrderFlow.sln" };
        proposed = proposed with { Solution = "OrderFlow.sln" };
        using var pair = SnapshotReader.Acquire(repo, "orderflow-r01", old, proposed);
        var baseline = pair.Manifest.Old;
        string file = Path.Combine(pair.DirectoryPath, "old", "global.json");
        byte[] original = File.ReadAllBytes(file);
        var policy = SdkServicing.Load("T05.1");
        void Denied(Action attempt, string name)
        {
            try { attempt(); }
            catch (InvalidDataException) { check(true, name); return; }
            throw new Exception(name);
        }
        Denied(() => SdkServicing.VerifyReceipt(null), "missing qualification rejected");
        Denied(() => SdkServicing.VerifyReceipt("{}"u8.ToArray()), "altered qualification rejected");
        Denied(() => (policy with { RequestedSdk = "10.0.114" }).Select(original), "unapproved requested SDK rejected");
        check(!policy.MatchesResolver("10.0.117", policy.MSBuild), "future effective SDK rejected");
        check(!policy.MatchesResolver(policy.EffectiveSdk, "18.0.38.57011"), "unexpected MSBuild rejected");
        check(!policy.QualifiedTools("10.0.17"), "unexpected runtime rejected");
        var changed = new Dictionary<string, string>(policy.Tools) { ["dotnet"] = new string('0', 64) };
        check(!(policy with { Tools = changed }).QualifiedTools(policy.Runtime), "binary fingerprint mismatch rejected");

        async Task Refused(SnapshotSession session, RevisionInventory side, string code, string name, string id = "T05.1")
        {
            var result = await BindingSupervisor.Bind(session, side, default, servicing: id);
            check(result.Gaps.Single().Code == code && result.Servicing == null && result.Projects.Length == 0, name);
        }
        await Refused(pair, baseline, "qualification-denied", "unknown authorization rejected", "T05.2");
        await Refused(pair, baseline with { Commit = new string('a', 40) }, "profile-denied", "unapproved revision rejected");
        using var untrusted = SnapshotReader.Acquire(repo, "external", old, proposed);
        await Refused(untrusted, untrusted.Manifest.Old, "profile-denied", "untrusted repository key rejected");
        File.SetAttributes(file, FileAttributes.Normal);
        File.AppendAllText(file, " ");
        await Refused(pair, baseline, "snapshot-integrity", "modified original global.json rejected");
    }
}
