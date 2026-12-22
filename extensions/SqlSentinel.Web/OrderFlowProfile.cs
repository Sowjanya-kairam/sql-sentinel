namespace SqlSentinel.Web;

public sealed record OrderFlowRevision(string Commit, string Tree);

public sealed record OrderFlowProfile(string Id, string Name, string Description,
    OrderFlowRevision Baseline, OrderFlowRevision Proposed)
{
    // Display pins from RC1's OrderFlowProfile.json and the approved consolidated trust entry.
    internal static readonly IReadOnlyList<OrderFlowProfile> All = Array.AsReadOnly(new[]
    {
        new OrderFlowProfile("consolidated", "OrderFlow Consolidated",
            "Required inputs, removed inputs, and named result columns.",
            new("4c0856dc0f3f930997b7921ae29ee22199e799cd", "bdbfc905ef65517d20e2749726947906af8fb8fe"),
            new("d36608e169ba16a7e5af010d708dd1ebb72560fd", "1988703e3375caec54eff65123be9fc3557c656b")),
        new OrderFlowProfile("r01", "OrderFlow R01",
            "Optional parameter and deployment-order compatibility.",
            new("e86de3332afcbaed5f08dfb827ce03844277d177", "2973e2bed65e746b6d275ad5c4347f3d72dd4fd1"),
            new("9da8a18bede7a9c6eb63b680790ce049fab1ac63", "9243088b54d2ff026a85dc20853d1d04f90feded"))
    });
}
