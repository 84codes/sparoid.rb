# frozen_string_literal: true

require "test_helper"
require "local_servers"

class IPServicesTest < Minitest::Test
  include LocalServers

  def teardown
    Sparoid.ip_services = nil
    ENV.delete("SPAROID_IP_SERVICES")
  end

  def test_falls_back_in_order_until_a_valid_answer
    stub_request(:get, "https://a.example/").to_return(status: 429)
    stub_request(:get, "https://b.example/").to_timeout
    stub_request(:get, "https://c.example/ip?q=1").to_return(body: "<html>oops</html>")
    stub_request(:get, "https://d.example/").to_return(body: "203.0.113.7\n")
    unused = stub_request(:get, "https://e.example/").to_return(body: "198.51.100.9")
    services = "https://a.example,https://b.example,https://c.example/ip?q=1,https://d.example,https://e.example"

    assert_equal "203.0.113.7", public_ip(services, Socket::AF_INET, Resolv::IPv4)
    assert_not_requested unused
  end

  def test_answer_of_the_wrong_family_is_skipped
    stub_request(:get, "https://a.example/").to_return(body: "203.0.113.7")
    stub_request(:get, "https://b.example/").to_return(body: "2001:db8::1")

    ip = public_ip("https://a.example,https://b.example", Socket::AF_INET6, Resolv::IPv6)
    assert_equal Resolv::IPv6.create("2001:db8::1"), Resolv::IPv6.create(ip)
  end

  def test_non_global_ipv6_answer_is_skipped
    stub_request(:get, "https://a.example/").to_return(body: "fd00::1")
    stub_request(:get, "https://b.example/").to_return(body: "2001:db8::1")

    ip = public_ip("https://a.example,https://b.example", Socket::AF_INET6, Resolv::IPv6)
    assert_equal Resolv::IPv6.create("2001:db8::1"), Resolv::IPv6.create(ip)
  end

  def test_http_connects_over_the_requested_family
    with_http_server do |port|
      service = parse("http://localhost:#{port}").first
      assert_equal "127.0.0.1", service.lookup(Socket::AF_INET)
      assert_raises(SystemCallError, SocketError) { service.lookup(Socket::AF_INET6) }
    end
  end

  def test_http_over_ipv6
    with_http_server("::1") do |port|
      service = parse("http://[::1]:#{port}").first
      assert_equal "::1", service.lookup(Socket::AF_INET6)
      assert_raises(SystemCallError, SocketError) { service.lookup(Socket::AF_INET) }
    end
  rescue Errno::EAFNOSUPPORT, Errno::EADDRNOTAVAIL
    skip "No IPv6"
  end

  def test_dns_address_record
    with_dns_server(Resolv::DNS::Resource::IN::A.new("203.0.113.7")) do |port, queries|
      assert_equal "203.0.113.7", parse("dns://localhost:#{port}/myip.example").first.lookup(Socket::AF_INET)
      assert_equal ["myip.example", Resolv::DNS::Resource::IN::A], queries.pop
    end
  end

  def test_dns_over_ipv6
    with_dns_server(Resolv::DNS::Resource::IN::AAAA.new("2001:db8::1"), "::1") do |port, queries|
      ip = parse("dns://[::1]:#{port}/myip.example").first.lookup(Socket::AF_INET6)
      assert_equal Resolv::IPv6.create("2001:db8::1"), Resolv::IPv6.create(ip)
      assert_equal ["myip.example", Resolv::DNS::Resource::IN::AAAA], queries.pop
    end
  rescue Errno::EAFNOSUPPORT, Errno::EADDRNOTAVAIL
    skip "No IPv6"
  end

  def test_dns_txt_record
    with_dns_server(Resolv::DNS::Resource::IN::TXT.new("203.0.113.7")) do |port, queries|
      service = parse("dns://127.0.0.1:#{port}/%6Dyip.example?type=TXT").first
      assert_equal "203.0.113.7", service.lookup(Socket::AF_INET)
      assert_equal ["myip.example", Resolv::DNS::Resource::IN::TXT], queries.pop
    end
  end

  def test_invalid_services_are_rejected
    ["", " , ", "icanhazip.com", "ftp://a.example", "https://", "dns://a.example", "dns:///myip.example",
     "dns://a.example/myip.example?type=MX", []].each do |uris|
      assert_raises(ArgumentError, uris.inspect) { parse(uris) }
    end
  end

  def test_configured_services_can_be_extended
    Sparoid.ip_services = "https://a.example"
    Sparoid.ip_services = ["dns://b.example/myip.example", *Sparoid.ip_services]
    assert_equal [Sparoid::IPServices::DNSService, Sparoid::IPServices::HTTPService], Sparoid.ip_services.map(&:class)
  end

  def test_configuration_precedence # rubocop:disable Metrics/AbcSize
    %w[default env module instance].each_with_index do |name, i|
      stub_request(:get, "https://#{name}.example/").to_return(body: "203.0.113.#{i}")
    end
    Sparoid::IPServices.stub_const(:DEFAULT, ["https://default.example"]) do
      assert_equal ["203.0.113.0"], resolve(Sparoid::Instance.new)
      ENV["SPAROID_IP_SERVICES"] = "https://env.example"
      assert_equal ["203.0.113.1"], resolve(Sparoid::Instance.new)
      Sparoid.ip_services = ["https://module.example"]
      assert_equal ["203.0.113.2"], resolve(Sparoid::Instance.new)
      assert_equal ["203.0.113.2"], resolve(Sparoid)
      assert_equal ["203.0.113.3"], resolve(Sparoid::Instance.new(ip_services: "https://instance.example"))
    end
  end

  private

  def parse(uris)
    Sparoid::IPServices.parse(uris)
  end

  def public_ip(uris, family, ip_class)
    Sparoid.send(:public_ip, parse(uris), family, ip_class)&.to_s
  end

  def resolve(sparoid)
    sparoid.send(:public_ips).map(&:to_s)
  end
end
