import math
import os
import sys
import bpy
import bmesh
from mathutils import Vector, Euler

OUT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "assets", "renders"))
os.makedirs(OUT_DIR, exist_ok=True)


def clear_scene():
    bpy.ops.wm.read_factory_settings(use_empty=True)


def make_material(name, base_color, metallic=0.0, roughness=0.35, emission_color=(0, 0, 0, 1), emission_strength=0.0, coat=0.0):
    mat = bpy.data.materials.new(name=name)
    mat.use_nodes = True
    nt = mat.node_tree
    bsdf = next(n for n in nt.nodes if n.bl_idname == "ShaderNodeBsdfPrincipled")
    bsdf.inputs["Base Color"].default_value = base_color
    bsdf.inputs["Metallic"].default_value = metallic
    bsdf.inputs["Roughness"].default_value = roughness
    bsdf.inputs["Emission Color"].default_value = emission_color
    bsdf.inputs["Emission Strength"].default_value = emission_strength
    if "Coat Weight" in bsdf.inputs:
        bsdf.inputs["Coat Weight"].default_value = coat
    return mat


def create_extruded_poly_object(name, points_2d, depth, bevel_width=0.03, mat=None):
    """Create a solid 3D extruded prism from a 2D closed polygon (XY plane, extruded along Z)."""
    mesh = bpy.data.meshes.new(name + "_mesh")
    obj = bpy.data.objects.new(name, mesh)
    bpy.context.collection.objects.link(obj)

    bm = bmesh.new()
    verts = [bm.verts.new((x, y, -depth / 2.0)) for (x, y) in points_2d]
    face = bm.faces.new(verts)
    bmesh.ops.recalc_face_normals(bm, faces=[face])

    extruded = bmesh.ops.extrude_face_region(bm, geom=[face])
    ext_verts = [ele for ele in extruded["geom"] if isinstance(ele, bmesh.types.BMVert)]
    bmesh.ops.translate(bm, verts=ext_verts, vec=(0.0, 0.0, depth))
    bmesh.ops.recalc_face_normals(bm, faces=bm.faces)
    bm.to_mesh(mesh)
    bm.free()

    if bevel_width > 0:
        bev = obj.modifiers.new("Bevel", "BEVEL")
        bev.width = bevel_width
        bev.segments = 3
        bev.limit_method = "ANGLE"

    if mat:
        obj.data.materials.append(mat)
    return obj


def create_n_letter(parent, mat_body, mat_inlay=None, scale=1.0, bold=False):
    """Build a crisp architectural 3D 'N' from cleanly mitered segments."""
    w = 0.34 if bold else 0.25
    half_x = 0.85 * scale
    half_y = 1.05 * scale
    w *= scale
    depth = 0.38 * scale

    # Left vertical bar
    left_pts = [
        (-half_x, -half_y),
        (-half_x + w, -half_y),
        (-half_x + w, half_y),
        (-half_x, half_y),
    ]
    # Right vertical bar
    right_pts = [
        (half_x - w, -half_y),
        (half_x, -half_y),
        (half_x, half_y),
        (half_x - w, half_y),
    ]
    # Diagonal bar connecting top-left inner/outer to bottom-right
    diag_pts = [
        (-half_x, half_y),
        (-half_x + w * 1.15, half_y),
        (half_x, -half_y),
        (half_x - w * 1.15, -half_y),
    ]

    parts = []
    for idx, pts in enumerate([left_pts, right_pts, diag_pts]):
        part = create_extruded_poly_object(f"N_Part_{idx}", pts, depth, bevel_width=0.03 * scale, mat=mat_body)
        part.parent = parent
        parts.append(part)

    if mat_inlay is not None:
        # Thin glowing front face inlay slightly proud on +Z for neon accent
        inlay_d = 0.05 * scale
        inlay_z = depth / 2.0 + 0.012 * scale
        pad = 0.06 * scale
        for idx, pts in enumerate([
            [(-half_x + pad, -half_y + pad), (-half_x + w - pad, -half_y + pad),
             (-half_x + w - pad, half_y - pad), (-half_x + pad, half_y - pad)],
            [(half_x - w + pad, -half_y + pad), (half_x - pad, -half_y + pad),
             (half_x - pad, half_y - pad), (half_x - w + pad, half_y - pad)],
            [(-half_x + pad * 1.2, half_y - pad), (-half_x + w * 1.15 - pad * 0.5, half_y - pad),
             (half_x - pad * 1.2, -half_y + pad), (half_x - w * 1.15 + pad * 0.5, -half_y + pad)],
        ]):
            inlay = create_extruded_poly_object(f"N_Inlay_{idx}", pts, inlay_d, bevel_width=0.01 * scale, mat=mat_inlay)
            inlay.location.z = inlay_z
            inlay.parent = parent
            parts.append(inlay)

    return parts


def create_wifi_arc(name, center_xy, radius, thickness, start_deg, end_deg, depth, mat, parent=None, steps=36):
    """Create a thick rounded 3D Wi-Fi arc segment in XY plane."""
    cx, cy = center_xy
    r_in = radius - thickness / 2.0
    r_out = radius + thickness / 2.0
    pts = []

    # Outer arc from start_deg to end_deg
    for i in range(steps + 1):
        t = i / steps
        ang = math.radians(start_deg + (end_deg - start_deg) * t)
        pts.append((cx + r_out * math.cos(ang), cy + r_out * math.sin(ang)))

    # Rounded end cap at end_deg
    end_ang = math.radians(end_deg)
    cap_center_x = cx + radius * math.cos(end_ang)
    cap_center_y = cy + radius * math.sin(end_ang)
    for i in range(1, 7):
        ca = end_ang + math.pi * (i / 7.0)
        # Normal outward at end_deg points along (cos(end+90), sin(end+90))
        ca = end_ang + (math.pi * i / 7.0)
        pts.append((
            cap_center_x + (thickness / 2.0) * math.cos(ca),
            cap_center_y + (thickness / 2.0) * math.sin(ca),
        ))

    # Inner arc back from end_deg to start_deg
    for i in range(steps, -1, -1):
        t = i / steps
        ang = math.radians(start_deg + (end_deg - start_deg) * t)
        pts.append((cx + r_in * math.cos(ang), cy + r_in * math.sin(ang)))

    # Rounded start cap at start_deg
    start_ang = math.radians(start_deg)
    cap_s_x = cx + radius * math.cos(start_ang)
    cap_s_y = cy + radius * math.sin(start_ang)
    for i in range(1, 7):
        ca = start_ang + math.pi + (math.pi * i / 7.0)
        pts.append((
            cap_s_x + (thickness / 2.0) * math.cos(ca),
            cap_s_y + (thickness / 2.0) * math.sin(ca),
        ))

    obj = create_extruded_poly_object(name, pts, depth, bevel_width=thickness * 0.14, mat=mat)
    if parent:
        obj.parent = parent
    return obj


def create_rounded_squircle(name, size, radius, depth, mat, parent=None):
    hs = size / 2.0
    r = min(radius, hs * 0.48)
    pts = []
    corners = [
        (hs - r, hs - r, 0, 90),
        (-hs + r, hs - r, 90, 180),
        (-hs + r, -hs + r, 180, 270),
        (hs - r, -hs + r, 270, 360),
    ]
    for cx, cy, a0, a1 in corners:
        for i in range(9):
            a = math.radians(a0 + (a1 - a0) * (i / 8.0))
            pts.append((cx + r * math.cos(a), cy + r * math.sin(a)))
    obj = create_extruded_poly_object(name, pts, depth, bevel_width=0.05, mat=mat)
    if parent:
        obj.parent = parent
    return obj


def setup_world_and_lights(dark_bg=True):
    world = bpy.data.worlds.new("StudioWorld")
    bpy.context.scene.world = world
    world.use_nodes = True
    bg = next(n for n in world.node_tree.nodes if n.bl_idname == "ShaderNodeBackground")
    if dark_bg:
        bg.inputs["Color"].default_value = (0.015, 0.024, 0.048, 1.0)
        bg.inputs["Strength"].default_value = 0.8
    else:
        bg.inputs["Color"].default_value = (0.05, 0.08, 0.14, 1.0)
        bg.inputs["Strength"].default_value = 1.2

    # Key light
    key_data = bpy.data.lights.new("KeyLight", type="AREA")
    key_data.energy = 180.0
    key_data.size = 5.0
    key_data.color = (0.88, 0.96, 1.0)
    key = bpy.data.objects.new("KeyLight", key_data)
    bpy.context.collection.objects.link(key)
    key.location = (3.5, -4.2, 4.5)
    key.rotation_euler = Euler((math.radians(52), 0, math.radians(38)), "XYZ")

    # Cyan rim light
    rim_data = bpy.data.lights.new("RimCyan", type="AREA")
    rim_data.energy = 140.0
    rim_data.size = 4.0
    rim_data.color = (0.0, 0.92, 1.0)
    rim = bpy.data.objects.new("RimCyan", rim_data)
    bpy.context.collection.objects.link(rim)
    rim.location = (-4.0, 2.5, 2.5)
    rim.rotation_euler = Euler((math.radians(72), 0, math.radians(-125)), "XYZ")

    # Emerald bottom accent light
    fill_data = bpy.data.lights.new("FillEmerald", type="AREA")
    fill_data.energy = 85.0
    fill_data.size = 4.5
    fill_data.color = (0.1, 1.0, 0.65)
    fill = bpy.data.objects.new("FillEmerald", fill_data)
    bpy.context.collection.objects.link(fill)
    fill.location = (2.8, 2.8, -2.5)
    fill.rotation_euler = Euler((math.radians(118), 0, math.radians(140)), "XYZ")


def render_animated_logo():
    clear_scene()
    scene = bpy.context.scene
    scene.render.engine = "BLENDER_EEVEE"
    scene.eevee.taa_render_samples = 24
    scene.render.resolution_x = 512
    scene.render.resolution_y = 512
    scene.render.resolution_percentage = 100
    scene.render.image_settings.file_format = "PNG"
    scene.render.image_settings.color_mode = "RGBA"
    scene.render.film_transparent = False
    scene.view_settings.view_transform = "AgX"
    scene.view_settings.look = "AgX - Medium High Contrast"

    setup_world_and_lights(dark_bg=True)

    # Materials
    mat_bg_disc = make_material("BgDisc", (0.012, 0.018, 0.036, 1.0), metallic=0.0, roughness=0.95, coat=0.0)
    mat_ring = make_material("TechRing", (0.02, 0.06, 0.12, 1.0), metallic=0.75, roughness=0.25,
                             emission_color=(0.0, 0.78, 1.0, 1.0), emission_strength=2.2)
    mat_n_body = make_material("N_Metal", (0.06, 0.10, 0.18, 1.0), metallic=0.92, roughness=0.16, coat=0.75)
    mat_n_inlay = make_material("N_Neon", (0.0, 0.80, 1.0, 1.0), metallic=0.1, roughness=0.12,
                                emission_color=(0.0, 0.80, 1.0, 1.0), emission_strength=2.8)
    mat_text = make_material("BrandText", (0.85, 0.95, 1.0, 1.0), metallic=0.80, roughness=0.22,
                             emission_color=(0.0, 0.78, 1.0, 1.0), emission_strength=0.9)
    mat_dot = make_material("SignalDot", (0.05, 0.96, 0.65, 1.0), metallic=0.1, roughness=0.12,
                            emission_color=(0.05, 0.96, 0.65, 1.0), emission_strength=3.6)

    arc_mats = []
    for i in range(3):
        col = (0.0, 0.85, 1.0, 1.0) if i < 2 else (0.05, 0.98, 0.68, 1.0)
        arc_mats.append(make_material(f"ArcMat_{i}", col, metallic=0.15, roughness=0.15,
                                      emission_color=col, emission_strength=1.2))

    # Seamless dark studio world background (remove finite backdrop plane to avoid corner edge)
    # Subtle inner radial shadow disc right behind emblem if needed, or clean dark world.

    # Subtle glowing pedestal ring framing the whole emblem cleanly
    bpy.ops.mesh.primitive_torus_add(
        major_radius=2.12, minor_radius=0.032, major_segments=96, minor_segments=16,
        location=(0, 0.45, 0.42), rotation=(math.radians(90), 0, 0)
    )
    ring_obj = bpy.context.active_object
    ring_obj.data.materials.append(mat_ring)

    # Root empty for animated emblem (stands upright in XZ plane: X right, Z up, Y depth)
    emblem_root = bpy.data.objects.new("EmblemRoot", None)
    bpy.context.collection.objects.link(emblem_root)
    emblem_root.location = (-0.28, 0.0, 0.36)
    emblem_root.rotation_euler = Euler((math.radians(90), 0, 0), "XYZ")

    # Build N and Wi-Fi arcs in emblem local XY (rotated upright via parent)
    create_n_letter(emblem_root, mat_n_body, mat_n_inlay, scale=0.72, bold=True)

    # Wi-Fi origin dot cleanly separated upper-right of the N
    wifi_origin = (0.76, 0.56)
    bpy.ops.mesh.primitive_uv_sphere_add(radius=0.12, segments=24, ring_count=16, location=(wifi_origin[0], wifi_origin[1], 0.04))
    dot_obj = bpy.context.active_object
    dot_obj.parent = emblem_root
    dot_obj.data.materials.append(mat_dot)

    # Three radiating Wi-Fi arcs cleanly inside the tech ring
    arc_specs = [
        (0.32, 0.12),
        (0.58, 0.125),
        (0.84, 0.13),
    ]
    for i, (rad, thick) in enumerate(arc_specs):
        arc = create_wifi_arc(f"WifiArc_{i}", wifi_origin, rad, thick, 2.0, 92.0, 0.28, arc_mats[i], parent=emblem_root)
        arc.location.z = 0.04

    # Brand text "Nopusbyedpi" below emblem using clean Segoe UI Bold without spike-prone bevel
    bpy.ops.object.text_add(location=(0.0, -0.05, -2.06), rotation=(math.radians(90), 0, 0))
    txt = bpy.context.active_object
    txt.data.body = "Nopusbyedpi"
    txt.data.align_x = "CENTER"
    txt.data.align_y = "CENTER"
    txt.data.size = 0.54
    txt.data.extrude = 0.045
    txt.data.bevel_depth = 0.0
    txt.data.space_character = 1.06
    font_path = r"C:\Windows\Fonts\segoeuib.ttf"
    if os.path.exists(font_path):
        txt.data.font = bpy.data.fonts.load(font_path)
    txt.data.materials.append(mat_text)

    # Camera framed comfortably for emblem + ring + brand text
    cam_data = bpy.data.cameras.new("MainCam")
    cam_data.lens = 40.0
    cam = bpy.data.objects.new("MainCam", cam_data)
    bpy.context.collection.objects.link(cam)
    cam.location = (0.0, -7.2, -0.08)
    cam.rotation_euler = Euler((math.radians(90), 0, 0), "XYZ")
    scene.camera = cam

    # Animate 48 frames (seamless loop)
    total_frames = 48
    scene.frame_start = 1
    scene.frame_end = total_frames

    frames_dir = os.path.join(OUT_DIR, "gif_frames")
    os.makedirs(frames_dir, exist_ok=True)

    for f in range(1, total_frames + 1):
        t = (f - 1) / float(total_frames)
        ang = 2.0 * math.pi * t

        # Smooth 3D turntable sway + floating bob
        emblem_root.rotation_euler.z = math.radians(18.0) * math.sin(ang)
        emblem_root.rotation_euler.x = math.radians(90.0 + 6.0 * math.cos(ang))
        emblem_root.location.z = 0.36 + 0.07 * math.sin(ang * 2.0)

        # Tech ring subtle pulse
        ring_bsdf = next(n for n in mat_ring.node_tree.nodes if n.bl_idname == "ShaderNodeBsdfPrincipled")
        ring_bsdf.inputs["Emission Strength"].default_value = 1.6 + 1.0 * (0.5 + 0.5 * math.sin(ang))

        # Sequential Wi-Fi signal pulse (traveling wave across arcs 0 -> 1 -> 2)
        for i, amat in enumerate(arc_mats):
            absdf = next(n for n in amat.node_tree.nodes if n.bl_idname == "ShaderNodeBsdfPrincipled")
            phase = (t * 2.0 - i * 0.24) % 1.0
            # Sharp bright pulse then smooth decay without over-clipping to white
            pulse = math.exp(-((phase - 0.25) / 0.16) ** 2) + math.exp(-((phase - 1.25) / 0.16) ** 2)
            absdf.inputs["Emission Strength"].default_value = 0.8 + 4.8 * min(1.0, pulse)

        # N inlay gentle breath
        nbsdf = next(n for n in mat_n_inlay.node_tree.nodes if n.bl_idname == "ShaderNodeBsdfPrincipled")
        nbsdf.inputs["Emission Strength"].default_value = 2.2 + 1.4 * (0.5 + 0.5 * math.sin(ang))

        scene.frame_set(f)
        scene.render.filepath = os.path.join(frames_dir, f"frame_{f:04d}.png")
        bpy.ops.render.render(write_still=True)

    # Also render a crisp high-res splash PNG at peak pulse frame 10
    scene.frame_set(10)
    scene.render.filepath = os.path.join(OUT_DIR, "nopusbyedpi_splash.png")
    bpy.ops.render.render(write_still=True)


def render_tray_icon(variant_name, primary_col, accent_col, badge_border_col):
    """Render crisp 512x512 transparent icon (ONLY N + Wi-Fi, NO text) for .ico generation."""
    clear_scene()
    scene = bpy.context.scene
    scene.render.engine = "BLENDER_EEVEE"
    scene.eevee.taa_render_samples = 24
    scene.render.resolution_x = 512
    scene.render.resolution_y = 512
    scene.render.resolution_percentage = 100
    scene.render.image_settings.file_format = "PNG"
    scene.render.image_settings.color_mode = "RGBA"
    scene.render.film_transparent = True
    scene.view_settings.view_transform = "AgX"

    setup_world_and_lights(dark_bg=False)

    mat_badge = make_material("BadgeBg", (0.04, 0.065, 0.125, 1.0), metallic=0.3, roughness=0.25, coat=0.6)
    mat_border = make_material("BadgeBorder", badge_border_col, metallic=0.4, roughness=0.2,
                               emission_color=badge_border_col, emission_strength=1.8)
    mat_n = make_material("IconN", primary_col, metallic=0.15, roughness=0.15,
                          emission_color=primary_col, emission_strength=3.4)
    mat_wifi = make_material("IconWifi", accent_col, metallic=0.1, roughness=0.15,
                             emission_color=accent_col, emission_strength=4.2)

    root = bpy.data.objects.new("IconRoot", None)
    bpy.context.collection.objects.link(root)
    root.rotation_euler = Euler((math.radians(90), 0, 0), "XYZ")

    # Dark rounded squircle backing + subtle outer glow frame for clear visibility on light/dark taskbars
    create_rounded_squircle("OuterBorder", 3.55, 0.85, 0.16, mat_border, parent=root).location.z = -0.22
    create_rounded_squircle("InnerBadge", 3.30, 0.76, 0.24, mat_badge, parent=root).location.z = -0.12

    # Thick, bold N placed lower-left for instant 16x16 readability
    n_holder = bpy.data.objects.new("NHolder", None)
    bpy.context.collection.objects.link(n_holder)
    n_holder.parent = root
    n_holder.location = (-0.50, -0.25, 0.14)
    create_n_letter(n_holder, mat_n, mat_inlay=None, scale=0.80, bold=True)

    # Bold Wi-Fi origin dot & 3 thick arcs cleanly balanced upper-right inside squircle
    wifi_origin = (0.36, 0.28)
    bpy.ops.mesh.primitive_uv_sphere_add(radius=0.14, segments=24, ring_count=16, location=(wifi_origin[0], wifi_origin[1], 0.18))
    dot = bpy.context.active_object
    dot.parent = root
    dot.data.materials.append(mat_wifi)

    for i, (rad, thick) in enumerate([(0.39, 0.15), (0.71, 0.15), (1.03, 0.15)]):
        arc = create_wifi_arc(f"IconWifiArc_{i}", wifi_origin, rad, thick, 0.0, 90.0, 0.28, mat_wifi, parent=root)
        arc.location.z = 0.18

    # Orthographic camera so small tray sizes stay razor-sharp with zero distortion
    cam_data = bpy.data.cameras.new("OrthoCam")
    cam_data.type = "ORTHO"
    cam_data.ortho_scale = 3.85
    cam = bpy.data.objects.new("OrthoCam", cam_data)
    bpy.context.collection.objects.link(cam)
    cam.location = (0.0, -5.0, 0.0)
    cam.rotation_euler = Euler((math.radians(90), 0, 0), "XYZ")
    scene.camera = cam

    scene.render.filepath = os.path.join(OUT_DIR, f"icon_{variant_name}.png")
    bpy.ops.render.render(write_still=True)


if __name__ == "__main__":
    mode = sys.argv[-1] if len(sys.argv) > 1 else "all"
    if mode in ("all", "logo"):
        render_animated_logo()
    if mode in ("all", "icons"):
        render_tray_icon(
            "active",
            primary_col=(0.0, 0.94, 1.0, 1.0),
            accent_col=(0.12, 1.0, 0.68, 1.0),
            badge_border_col=(0.0, 0.72, 0.92, 1.0),
        )
        render_tray_icon(
            "paused",
            primary_col=(0.58, 0.66, 0.76, 1.0),
            accent_col=(0.98, 0.64, 0.12, 1.0),
            badge_border_col=(0.40, 0.46, 0.56, 1.0),
        )
    print("BLENDER_BRANDING_DONE")
