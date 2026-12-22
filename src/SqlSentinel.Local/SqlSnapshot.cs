using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

internal static class SqlSnapshot
{
    internal static SqlRevision Extract(SnapshotSession session, RevisionInventory side, CancellationToken cancellation = default) =>
        SqlContractExtractor.Extract(side, file => ReadFile(Path.Combine(session.DirectoryPath, side.Role, file.Path), file.Length),
            cancellation);

    private static byte[]? ReadFile(string path, int length)
    {
        using var stream = File.OpenRead(path);
        // Read at most the size admitted by T03. A length mismatch is rejected by the extractor.
        if (stream.Length != length) return null;
        var bytes = new byte[length];
        stream.ReadExactly(bytes);
        return stream.ReadByte() == -1 ? bytes : null;
    }
}
