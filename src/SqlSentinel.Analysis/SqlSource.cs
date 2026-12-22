using System.Text;

namespace SqlSentinel.Analysis;

internal sealed class SqlSource
{
    private readonly List<int> lineStarts = [0];

    private SqlSource(string text, string encoding, int bomLength)
    {
        (Text, EncodingName, BomLength) = (text, encoding, bomLength);
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
                i++;
            else if (text[i] is not ('\r' or '\n'))
                continue;
            lineStarts.Add(i + 1);
        }
    }

    internal string Text { get; }
    internal string EncodingName { get; }
    internal int BomLength { get; }

    internal static SqlSource Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.StartsWith(Encoding.UTF32.Preamble) || bytes.StartsWith(new byte[] { 0, 0, 0xfe, 0xff }))
            throw new DecoderFallbackException();
        if (bytes.StartsWith(Encoding.Unicode.Preamble))
            return new(new UnicodeEncoding(false, false, true).GetString(bytes[2..]), "UTF-16LE", 2);
        if (bytes.StartsWith(Encoding.BigEndianUnicode.Preamble))
            return new(new UnicodeEncoding(true, false, true).GetString(bytes[2..]), "UTF-16BE", 2);
        int bom = bytes.StartsWith(Encoding.UTF8.Preamble) ? 3 : 0;
        return new(new UTF8Encoding(false, true).GetString(bytes[bom..]), "UTF-8", bom);
    }

    internal Anchor Span(int offset, int length)
    {
        if (length < 0 || !Boundary(offset) || length > Text.Length - offset || !Boundary(offset + length))
            throw new InvalidDataException("SQL fragment does not map to a physical source range.");
        (int line, int column) = Position(offset);
        (int endLine, int endColumn) = Position(offset + length);
        return new(offset, length, line, column, endLine, endColumn);
    }

    // A diagnostic may point at EOF. An unmappable location never becomes a source anchor.
    internal Anchor? Point(int offset) => Boundary(offset) ? Span(offset, 0) : null;

    private bool Boundary(int offset) => offset >= 0 && offset <= Text.Length &&
        (offset == 0 || offset == Text.Length ||
            !(Text[offset - 1] == '\r' && Text[offset] == '\n') &&
            !(char.IsHighSurrogate(Text[offset - 1]) && char.IsLowSurrogate(Text[offset])));

    private (int Line, int Column) Position(int offset)
    {
        int line = lineStarts.BinarySearch(offset);
        if (line < 0) line = ~line - 1;
        return (line + 1, offset - lineStarts[line] + 1);
    }
}
