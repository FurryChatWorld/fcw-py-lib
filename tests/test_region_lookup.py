import json
import re

import pytest

from fcw_py_lib.region_lookup import (
    _REGION_JSON,
    _REGION_ROWS,
    normalize_region_name,
    resolve_region_prefix,
)


def test_normalize_region_name_strips_suffix():
    assert normalize_region_name("佛山市") == "佛山"
    assert normalize_region_name("海淀区") == "海淀"
    assert normalize_region_name("浦东新区") == "浦东"
    assert normalize_region_name("井陉矿区") == "井陉"
    assert normalize_region_name("神农架林区") == "神农架"
    assert normalize_region_name("内蒙古自治区") == "内蒙古"
    assert normalize_region_name("香港特别行政区") == "香港"
    assert normalize_region_name(" 杭州市 ") == "杭州"
    assert normalize_region_name("") == ""


def test_normalize_region_name_keeps_short_value():
    # 名称本身等于后缀时不能整体删掉，否则会得到空字符串
    assert normalize_region_name("市") == "市"


@pytest.mark.parametrize(
    ("keyword", "expected"),
    [
        ("广东省", "440"),
        ("北京", "110"),
        ("北京市", "110"),
        ("内蒙古自治区", "150"),
        ("香港", "810"),
        ("香港特别行政区", "810"),
        ("澳门", "820"),
        ("台湾省", "710"),
    ],
)
def test_resolve_province_returns_three_digit_prefix(keyword, expected):
    assert resolve_region_prefix(keyword) == expected


@pytest.mark.parametrize(
    ("keyword", "expected"),
    [
        ("佛山市", "440600"),
        ("佛山", "440600"),
        ("杭州市", "330100"),
        ("杭州", "330100"),
    ],
)
def test_resolve_city(keyword, expected):
    assert resolve_region_prefix(keyword) == expected


@pytest.mark.parametrize(
    ("keyword", "expected"),
    [
        # 直辖市市辖区
        ("海淀区", "110108"),
        ("海淀", "110108"),
        ("浦东新区", "310115"),
        ("浦东", "310115"),
        # 省直辖县级市
        ("济源市", "419001"),
        # 林区
        ("神农架林区", "429021"),
        ("神农架", "429021"),
        # 县级市（末两位 8x）
        ("辛集市", "130181"),
    ],
)
def test_resolve_district(keyword, expected):
    assert resolve_region_prefix(keyword) == expected


def test_resolve_prefers_higher_level_for_ambiguous_name():
    # “朝阳”同时是朝阳市与朝阳区，去后缀后优先返回地级市
    assert resolve_region_prefix("朝阳") == "211300"
    assert resolve_region_prefix("朝阳区") == "110105"
    # “吉林”同时是省与市，省级优先
    assert resolve_region_prefix("吉林") == "220"
    assert resolve_region_prefix("吉林市") == "220200"
    # “海南”同时是省与自治州，省级优先
    assert resolve_region_prefix("海南") == "460"


def test_resolve_duplicate_district_name_is_stable():
    # 杭州与南昌都有“西湖区”，取编码最小者（杭州），保证结果稳定
    assert resolve_region_prefix("西湖区") == "330106"


@pytest.mark.parametrize("keyword", ["", "   ", "火星市", "不存在的地区"])
def test_resolve_unknown_returns_none(keyword):
    assert resolve_region_prefix(keyword) is None


def test_region_json_is_a_code_to_name_mapping():
    payload = json.loads(_REGION_JSON)
    assert isinstance(payload, dict)
    assert len(payload) == len(_REGION_ROWS)
    assert all(isinstance(code, str) and isinstance(name, str) for code, name in payload.items())
    # 内联 JSON 的键顺序即编码升序，保证同名解析结果稳定
    assert list(payload) == [code for code, _ in _REGION_ROWS]


def test_region_rows_are_unique_and_well_formed():
    codes = [code for code, _ in _REGION_ROWS]
    assert len(codes) == len(set(codes))
    assert all(re.fullmatch(r"\d{6}", code) for code in codes)
    assert all(name.strip() and " " not in name for _, name in _REGION_ROWS)
    assert codes == sorted(codes)


def test_region_rows_cover_three_levels():
    provinces = [code for code, _ in _REGION_ROWS if code.endswith("0000")]
    cities = [code for code, _ in _REGION_ROWS if code.endswith("00") and not code.endswith("0000")]
    districts = [code for code, _ in _REGION_ROWS if not code.endswith("00")]

    assert len(provinces) >= 34
    assert {"710000", "810000", "820000"} <= set(provinces)
    assert len(cities) >= 330
    assert len(districts) >= 2800


def test_region_rows_exclude_development_zone_codes():
    # GB/T 2260 不使用末两位 71-79，这类编码是开发区 / 管理区等统计用扩展码
    extensions = [
        (code, name)
        for code, name in _REGION_ROWS
        if not code.endswith("00") and 71 <= int(code[-2:]) <= 79
    ]
    assert extensions == []
