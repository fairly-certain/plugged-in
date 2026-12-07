// Clean-room ITU-R BT.709 full-range NV12 (IOSurface Plane 0 r8Unorm + Plane 1 rg8Unorm)
// zero-copy Metal presentation shader for plugged-in iPadOS harness.

#include <metal_stdlib>
using namespace metal;

struct VertexOut {
    float4 position [[position]];
    float2 texCoord;
};

vertex VertexOut nv12Vertex(uint vertexID [[vertex_id]]) {
    // Full-screen triangle covering clip space [-1, 1] x [-1, 1] with top-left UV (0, 0).
    constexpr float2 positions[3] = {
        float2(-1.0, -1.0),
        float2( 3.0, -1.0),
        float2(-1.0,  3.0)
    };
    constexpr float2 texCoords[3] = {
        float2(0.0,  1.0),
        float2(2.0,  1.0),
        float2(0.0, -1.0)
    };

    VertexOut out;
    out.position = float4(positions[vertexID], 0.0, 1.0);
    out.texCoord = texCoords[vertexID];
    return out;
}

fragment float4 nv12Fragment(
    VertexOut in [[stage_in]],
    texture2d<float> yTex [[texture(0)]],
    texture2d<float> uvTex [[texture(1)]],
    sampler linearSampler [[sampler(0)]]
) {
    // Exact BT.709 full-range inverse matching plugged-in-media::pattern::yuv_to_rgb_bt709_full.
    const float y = yTex.sample(linearSampler, in.texCoord).r;
    const float2 uv = uvTex.sample(linearSampler, in.texCoord).rg - float2(128.0 / 255.0);
    const float u = uv.x;
    const float v = uv.y;

    const float r = y + 1.5748 * v;
    const float g = y - 0.1873 * u - 0.4681 * v;
    const float b = y + 1.8556 * u;

    return float4(saturate(float3(r, g, b)), 1.0);
}
