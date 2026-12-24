# frozen_string_literal: true

require "test_helper"

class IPRefreshIntervalTest < Minitest::Test # rubocop:disable Metrics/ClassLength
  def setup
    WebMock.reset_executed_requests!
    Sparoid.ip_services = ["https://a.example"]
    answer("203.0.113.1")
  end

  def teardown
    Sparoid.ip_services = nil
    Sparoid.ip_refresh_interval = nil
    ENV.delete("SPAROID_IP_REFRESH_INTERVAL")
  end

  def test_file_cache_is_refreshed_after_the_interval
    with_cache_file do |path|
      assert_equal ["203.0.113.1"], cached(Sparoid)
      answer("203.0.113.2")
      age(path, 59)
      assert_equal ["203.0.113.1"], cached(Sparoid)
      Sparoid.ip_refresh_interval = 30
      assert_equal ["203.0.113.2"], cached(Sparoid)
      age(path, 100)
      answer("203.0.113.3")
      Sparoid.ip_refresh_interval = 300
      assert_equal ["203.0.113.2"], cached(Sparoid)
    end
  end

  def test_file_cache_is_not_used_with_interval_zero
    with_cache_file do |path|
      Sparoid.ip_refresh_interval = 0
      assert_equal ["203.0.113.1"], cached(Sparoid)
      refute_path_exists path
      answer("203.0.113.2")
      assert_equal ["203.0.113.2"], cached(Sparoid)
    end
  end

  def test_file_cache_from_the_future_is_not_used
    with_cache_file do |path|
      assert_equal ["203.0.113.1"], cached(Sparoid)
      age(path, -100)
      answer("203.0.113.2")
      assert_equal ["203.0.113.2"], cached(Sparoid)
    end
  end

  def test_instance_never_refreshes_by_default
    instance = instance_with_clock
    assert_equal ["203.0.113.1"], cached(instance)
    answer("203.0.113.2")
    @now += 1_000_000
    assert_equal ["203.0.113.1"], cached(instance)
  end

  def test_instance_refreshes_after_the_interval
    instance = instance_with_clock(ip_refresh_interval: 30)
    assert_equal ["203.0.113.1"], cached(instance)
    answer("203.0.113.2")
    @now += 29
    assert_equal ["203.0.113.1"], cached(instance)
    @now += 1
    assert_equal ["203.0.113.2"], cached(instance)
  end

  def test_instance_uses_the_env_unless_given_an_interval
    ENV["SPAROID_IP_REFRESH_INTERVAL"] = "30"
    from_env = instance_with_clock
    own = instance_with_clock(ip_refresh_interval: 300)
    [from_env, own].each { |instance| cached(instance) }
    answer("203.0.113.2")
    @now += 30
    assert_equal ["203.0.113.2"], cached(from_env)
    assert_equal ["203.0.113.1"], cached(own)
  end

  def test_instance_does_not_cache_with_interval_zero
    instance = instance_with_clock(ip_refresh_interval: 0)
    assert_equal ["203.0.113.1"], cached(instance)
    answer("203.0.113.2")
    assert_equal ["203.0.113.2"], cached(instance)
  end

  def test_invalid_env_interval_is_rejected_before_the_lookup
    ENV["SPAROID_IP_REFRESH_INTERVAL"] = "abc"
    [Sparoid, Sparoid::Instance.new].each do |sparoid|
      error = assert_raises(ArgumentError) { cached(sparoid) }
      assert_equal 'Invalid IP refresh interval "abc"', error.message
    end
    assert_not_requested :get, "https://a.example/"
  end

  def test_instance_keeps_the_ip_when_a_refresh_fails
    instance = instance_with_clock(ip_refresh_interval: 30)
    cached(instance)
    failing = stub_request(:get, "https://a.example/").to_return(status: 429)
    @now += 30
    assert_output(nil, /Failed to retrieve public IPs/) { assert_equal ["203.0.113.1"], cached(instance) }
    WebMock.reset_executed_requests!
    assert_equal ["203.0.113.1"], cached(instance)
    assert_not_requested failing
  end

  def test_instance_keeps_the_address_of_the_family_that_failed
    instance = instance_with_clock(ip_refresh_interval: 30)
    lookups = [[Resolv::IPv6.create("2001:db8::1"), Resolv::IPv4.create("203.0.113.1")],
               [Resolv::IPv6.create("2001:db8::2")]]
    instance.define_singleton_method(:public_ips) { lookups.shift }
    cached(instance)
    @now += 30
    assert_equal ["2001:db8::2", "203.0.113.1"], cached(instance).map(&:downcase)
  end

  def test_invalid_intervals_are_rejected
    ["", "abc", -1, Float::NAN].each do |seconds|
      assert_raises(ArgumentError) { Sparoid.ip_refresh_interval = seconds }
      assert_raises(ArgumentError) { Sparoid::Instance.new(ip_refresh_interval: seconds) }
    end
  end

  private

  def answer(ip)
    stub_request(:get, "https://a.example/").to_return(body: ip)
  end

  def cached(sparoid)
    sparoid.send(:cached_public_ips).map(&:to_s)
  end

  def age(path, seconds)
    time = Time.now - seconds
    File.utime(time, time, path)
  end

  def instance_with_clock(...)
    @now ||= 0
    clock = -> { @now }
    Sparoid::Instance.new(...).tap { |i| i.define_singleton_method(:monotonic_time) { clock.call } }
  end

  def with_cache_file
    Dir.mktmpdir do |dir|
      path = File.join(dir, "public_ip")
      Sparoid.stub_const(:SPAROID_CACHE_PATH, path) { yield path }
    end
  end
end
