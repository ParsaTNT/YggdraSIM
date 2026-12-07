"""A linked file must see its target's template-default content."""

from SIMCARD.etsi_fs import (
    _build_name_path_index,
    build_default_state,
    rebuild_runtime_filesystem,
)
from SIMCARD.state import SimProfileEntry, SimProfileFsNode, SimProfileImage


def test_link_to_template_default_is_populated_before_link_is_resolved():
    image = SimProfileImage()
    image.nodes.extend(
        [
            SimProfileFsNode(
                path=("MF", "ADF.USIM"), name="ADF.USIM", kind="adf", fid="7FD0"
            ),
            SimProfileFsNode(
                path=("MF", "DF.TELECOM"), name="DF.TELECOM", kind="df", fid="7F10"
            ),
            SimProfileFsNode(
                path=("MF", "ADF.USIM", "EF.SMSS"),
                name="EF.SMSS",
                kind="ef",
                fid="6F43",
                structure="transparent",
            ),
            SimProfileFsNode(
                path=("MF", "DF.TELECOM", "EF.SMSS"),
                name="EF.SMSS",
                kind="ef",
                fid="6F43",
                structure="transparent",
                link_path=("7FD0", "6F43"),
            ),
        ]
    )
    state = build_default_state()
    for profile in state.profiles:
        profile.state = "disabled"
    aid = "A0000005591010FFFFFFFF8900001300"
    state.profiles.append(
        SimProfileEntry(
            aid=aid,
            iccid="89010000000000000000",
            state="enabled",
            profile_class="operational",
            profile_image=image,
            profile_source="upp",
        )
    )
    state.active_profile_aid = aid
    rebuild_runtime_filesystem(state)
    index = _build_name_path_index(state.nodes)
    target = state.nodes[index[("MF", "ADF.USIM", "EF.SMSS")]]
    linked = state.nodes[index[("MF", "DF.TELECOM", "EF.SMSS")]]
    assert target.data == b"\xff\xff"
    assert linked.data == target.data
