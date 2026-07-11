from security_audit import injection


def test_param_looks_url_bound():
    assert injection.param_looks_url_bound("redirect_uri")
    assert injection.param_looks_url_bound("next")
    assert injection.param_looks_url_bound("returnUrl")
    assert not injection.param_looks_url_bound("username")


def test_redirects_to_host_via_location_header():
    host = injection.CANARY_HOST
    assert injection.redirects_to_host(f"https://{host}/x", "", host)
    assert injection.redirects_to_host(f"//{host}/x", "", host)
    assert not injection.redirects_to_host("https://legit.example.com/", "", host)


def test_redirects_to_host_via_meta_refresh():
    host = injection.CANARY_HOST
    body = f"<meta http-equiv='refresh' content='0;url=https://{host}/'>"
    assert injection.redirects_to_host("", body, host)
    # Host present but no redirect mechanism -> not a redirect.
    assert not injection.redirects_to_host("", f"see {host} for details", host)


def test_lfi_signature():
    assert "passwd" in injection.lfi_signature("root:x:0:0:root:/root:/bin/bash\n")
    assert injection.lfi_signature("[extensions]\nini=stuff")
    assert injection.lfi_signature("nothing to see here") == ""


def test_is_time_delayed():
    # Baseline fast, test slow by ~sleep -> delayed.
    assert injection.is_time_delayed(0.2, 5.1, 5)
    # Ordinary jitter should not trip it.
    assert not injection.is_time_delayed(0.2, 0.9, 5)
    # Slow baseline but no added delay -> not delayed.
    assert not injection.is_time_delayed(4.0, 4.2, 5)


def test_payload_lists_embed_sleep_duration():
    assert all("sleep 3" in p for p in injection.cmdi_payloads(3))
    assert injection.redirect_payloads("h.example")[0].endswith("h.example/")


def test_ssti_evaluated():
    marker = "zqmark1"
    product = injection.SSTI_A * injection.SSTI_B
    assert injection.ssti_evaluated(marker, f"result: {marker}{product} done")
    # Payload reflected literally (not evaluated) must NOT count.
    assert not injection.ssti_evaluated(marker, f"{marker}{{{{{injection.SSTI_A}*{injection.SSTI_B}}}}}")
    assert not injection.ssti_evaluated(marker, "no marker here 1000448")


def test_ssti_payloads_carry_marker_and_expression():
    payloads = injection.ssti_payloads("MK")
    assert any(p == "MK{{1024*977}}" for p in payloads)
    assert all(p.startswith("MK") for p in payloads)


def test_xxe_payload_declares_file_entity():
    p = injection.xxe_payload("MK")
    assert "file:///etc/passwd" in p
    assert "MK&xxe;" in p


def test_param_looks_object_ref():
    assert injection.param_looks_object_ref("id")
    assert injection.param_looks_object_ref("user_id")
    assert injection.param_looks_object_ref("invoiceId")
    assert not injection.param_looks_object_ref("search")


def test_idor_signal():
    base = "Profile for Alice " + "x" * 200
    other = "Profile for Bob " + "y" * 200
    assert injection.idor_signal(base, 200, other)
    # Error / auth pages are not IDOR.
    assert not injection.idor_signal(base, 200, "404 Not Found")
    assert not injection.idor_signal(base, 403, other)
    # Identical response = same object, not cross-object access.
    assert not injection.idor_signal(base, 200, base)
