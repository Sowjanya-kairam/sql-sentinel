using System.Globalization;
using System.Text;
using System.Text.Json;

namespace SqlSentinel.Local;

internal static class CanonicalJson
{
    internal static byte[] Encode<T>(T value)
    {
        var output = new StringBuilder();
        Write(output, JsonSerializer.SerializeToElement(value));
        return Encoding.UTF8.GetBytes(output.ToString());
    }

    private static void Write(StringBuilder output, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                output.Append('{');
                string separator = "";
                foreach (var property in element.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    output.Append(separator);
                    Quote(output, property.Name);
                    output.Append(':');
                    Write(output, property.Value);
                    separator = ",";
                }
                output.Append('}');
                break;
            case JsonValueKind.Array:
                output.Append('[');
                string delimiter = "";
                foreach (var item in element.EnumerateArray())
                {
                    output.Append(delimiter);
                    Write(output, item);
                    delimiter = ",";
                }
                output.Append(']');
                break;
            case JsonValueKind.String:
                Quote(output, element.GetString()!);
                break;
            case JsonValueKind.Number:
                output.Append(element.GetInt64().ToString(CultureInfo.InvariantCulture));
                break;
            default:
                output.Append(element.GetRawText());
                break;
        }
    }

    private static void Quote(StringBuilder output, string value)
    {
        output.Append('"');
        foreach (char character in value)
        {
            if (character < ' ')
                output.Append("\\u").Append(((int)character).ToString("x4", CultureInfo.InvariantCulture));
            else
            {
                if (character is '"' or '\\') output.Append('\\');
                output.Append(character);
            }
        }
        output.Append('"');
    }
}
