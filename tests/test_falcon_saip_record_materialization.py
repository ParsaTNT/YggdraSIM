"""Preserve partial final records in a Profile Element file image."""

import pytest

from SIMCARD.etsi_fs import (
    _build_name_path_index,
    build_default_state,
    rebuild_runtime_filesystem,
)
from SIMCARD.saip_profile import _consume_profile_element, _materialize_gfm_via_pysim
from SIMCARD.saip_pysim_specs import GfmEntry
from SIMCARD.state import SimProfileEntry, SimProfileFsNode, SimProfileImage


@pytest.mark.parametrize(
    ("pe_type", "file_name", "fid", "path"),
    [
        ("mf", "ef-dir", b"\x2f\x00", ("MF", "EF.DIR")),
        ("mf", "ef-arr", b"\x2f\x06", ("MF", "EF.ARR")),
        ("isim", "ef-impu", b"\x6f\x04", ("MF", "ADF.ISIM", "EF.IMPU")),
    ],
)
def test_template_record_content_is_not_dropped_at_partial_final_record(
    pe_type, file_name, fid, path
):
    image = SimProfileImage()
    descriptor = {
        "fileDescriptor": b"\x42\x21\x00\x04",
        "fileID": fid,
        "efFileSize": b"\x0c",
    }
    _consume_profile_element(
        image,
        pe_type,
        {
            file_name: [
                ("fileDescriptor", descriptor),
                ("fillFileContent", b"abc"),
                ("fillFileOffset", 1),
                ("fillFileContent", b"defg"),
                ("fillFileContent", b"hi"),
            ]
        },
    )
    directory = next(node for node in image.nodes if node.path == path)
    assert directory.records == [b"abc\xff", b"defg", b"hi\xff\xff"]
    assert directory.fid == fid.hex().upper()


def test_record_fill_pattern_is_preserved_when_content_updates_part_of_a_record():
    image = SimProfileImage()
    descriptor = {
        "fileDescriptor": b"\x42\x21\x00\x04",
        "fileID": b"\x2f\x00",
        "efFileSize": b"\x08",
        "proprietaryEFInfo": {"repeatPattern": b"\xaa\xbb"},
    }
    _consume_profile_element(
        image,
        "mf",
        {"ef-dir": [("fileDescriptor", descriptor), ("fillFileContent", b"HI")]},
    )
    directory = next(node for node in image.nodes if node.path == ("MF", "EF.DIR"))
    assert directory.records == [b"HI\xaa\xbb", b"\xaa\xbb\xaa\xbb"]


@pytest.mark.parametrize("content", [[], [("fillFileContent", b"\x77")]])
def test_record_template_default_is_expanded_per_record_before_updates(content):
    image = SimProfileImage()
    descriptor = {
        "fileDescriptor": b"\x42\x21\x00\x04",
        "fileID": b"\x6f\x3c",
        "efFileSize": b"\x08",
    }
    _consume_profile_element(
        image,
        "usim",
        {
            "templateID": "2.23.143.1.2.4",
            "ef-sms": [("fileDescriptor", descriptor), *content],
        },
    )
    sms = next(
        node for node in image.nodes if node.path == ("MF", "ADF.USIM", "EF.SMS")
    )
    assert sms.records == [
        (b"\x77" if content else b"\x00") + b"\xff" * 3,
        b"\x00" + b"\xff" * 3,
    ]


def test_pattern_uses_template_record_count_when_descriptor_omits_file_size():
    image = SimProfileImage()
    descriptor = {
        "fileDescriptor": b"\x42\x21\x00\x04",
        "fileID": b"\x6f\xcf",
        "proprietaryEFInfo": {"repeatPattern": b"\xaa\xbb"},
    }
    _consume_profile_element(
        image,
        "opt-usim",
        {
            "templateID": "2.23.143.1.2.5",
            "ef-ext8": [("fileDescriptor", descriptor), ("fillFileContent", b"HI")],
        },
    )
    file = next(
        node for node in image.nodes if node.path == ("MF", "ADF.USIM", "EF.EXT8")
    )
    assert file.records == [b"HI\xaa\xbb"] + [b"\xaa\xbb\xaa\xbb"] * 9


@pytest.mark.parametrize("pe_type", ["usim", "isim"])
def test_ef_arr_uses_the_file_identifier_from_its_descriptor(pe_type):
    image = SimProfileImage()
    descriptor = {
        "fileDescriptor": b"\x42\x21\x00\x04",
        "fileID": b"\x6f\x06",
        "efFileSize": b"\x04",
    }
    _consume_profile_element(
        image,
        pe_type,
        {"ef-arr": [("fileDescriptor", descriptor), ("fillFileContent", b"A")]},
    )
    arr = next(node for node in image.nodes if node.name == "EF.ARR")
    assert arr.fid == "6F06"


def test_telecom_template_creates_phonebook_and_places_pbr_beneath_it():
    image = SimProfileImage()
    _consume_profile_element(
        image,
        "telecom",
        {
            "templateID": "2.23.143.1.2.3",
            "df-phonebook": [("fileDescriptor", {"fileID": b"\x5f\x3a"})],
            "ef-pbr": [
                (
                    "fileDescriptor",
                    {
                        "fileDescriptor": b"\x42\x21\x00\x04",
                        "fileID": b"\x4f\x30",
                        "efFileSize": b"\x04",
                    },
                ),
                ("fillFileContent", b"pbr!"),
            ],
        },
    )
    phonebook = next(
        node
        for node in image.nodes
        if node.path == ("MF", "DF.TELECOM", "DF.PHONEBOOK")
    )
    pbr = next(
        node
        for node in image.nodes
        if node.path == ("MF", "DF.TELECOM", "DF.PHONEBOOK", "EF.PBR")
    )
    assert phonebook.fid == "5F3A"
    assert pbr.fid == "4F30"
    assert pbr.records == [b"pbr!"]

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
    assert state.nodes[index[pbr.path]].records == [b"pbr!"]


def test_gfm_resolves_duplicate_fids_in_their_full_parent_paths():
    image = SimProfileImage()
    image.nodes.extend(
        [
            SimProfileFsNode(
                path=("MF", "ADF.USIM"), name="ADF.USIM", kind="adf", fid="7FD0"
            ),
            SimProfileFsNode(
                path=("MF", "DF.7F66"), name="DF.7F66", kind="df", fid="7F66"
            ),
            SimProfileFsNode(
                path=("MF", "DF.7F66", "DF.SOLSA"),
                name="DF.SOLSA",
                kind="df",
                fid="5F40",
            ),
        ]
    )

    def entry(path, kind, body=b""):
        return GfmEntry(
            path_fids=path,
            fid=path[-1],
            file_type=kind,
            df_name=b"",
            body=body,
            sfi_raw=None,
            arr=None,
            lcsi=None,
            rec_len=None,
            nb_rec=None,
            file_size=len(body) if body else None,
            high_update=False,
            read_and_update_when_deact=False,
            fill_pattern=None,
            fill_pattern_repeat=False,
            pstdo=None,
            link_path=(),
        )

    _materialize_gfm_via_pysim(
        image,
        (
            entry((0x3F00, 0x7FD0, 0x7F66), "DF"),
            entry((0x3F00, 0x7FD0, 0x7F66, 0x5F40), "DF"),
            entry((0x3F00, 0x7FD0, 0x7F66, 0x5F40, 0x4F40), "TR", b"child"),
        ),
    )
    target = ("MF", "ADF.USIM", "DF.7F66", "DF.SOLSA", "EF.MEXE-ST")
    assert next(node for node in image.nodes if node.path == target).data == b"child"


def test_unresolved_template_parent_is_not_silently_placed_at_root(monkeypatch):
    from types import SimpleNamespace

    from pySim.esim.saip.templates import ProfileTemplateRegistry

    template = SimpleNamespace(
        files_by_pename={"ef-pbr": SimpleNamespace(ppath=[0x5F99])}, files=[]
    )
    monkeypatch.setattr(ProfileTemplateRegistry, "get_by_oid", lambda _oid: template)
    with pytest.raises(ValueError, match="template parent"):
        _consume_profile_element(
            SimProfileImage(), "telecom", {"templateID": "test", "ef-pbr": []}
        )
