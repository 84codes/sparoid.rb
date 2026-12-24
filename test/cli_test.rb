# frozen_string_literal: true

require "test_helper"
require "sparoid/cli"

class CLITest < Minitest::Test
  KEY = "0" * 64

  def setup
    ENV["SPAROID_IP_SERVICES"] = "https://env.example"
    %w[env config flag].each_with_index do |name, i|
      stub_request(:get, "https://#{name}.example/").to_return(body: "203.0.113.#{i}")
    end
  end

  def teardown
    Sparoid.ip_services = nil
    Sparoid.ip_refresh_interval = nil
    ENV.delete("SPAROID_IP_SERVICES")
  end

  def test_ip_services_from_env
    assert_equal ["203.0.113.0"], public_ips_after_send
  end

  def test_ip_services_from_config_file
    assert_equal ["203.0.113.1"], public_ips_after_send(config: "ip-services = https://config.example\n")
  end

  def test_ip_services_from_flag
    ips = public_ips_after_send("--ip-services=https://flag.example", config: "ip-services = https://config.example\n")
    assert_equal ["203.0.113.2"], ips
  end

  def test_ip_refresh_interval_from_config_file
    public_ips_after_send(config: "ip-refresh-interval = 300\n")
    assert_in_delta 300, Sparoid.ip_refresh_interval
  end

  def test_ip_refresh_interval_from_flag
    public_ips_after_send("--ip-refresh-interval=10", config: "ip-refresh-interval = 300\n")
    assert_in_delta 10, Sparoid.ip_refresh_interval
  end

  private

  def public_ips_after_send(*args, config: "")
    Tempfile.create("sparoid.ini") do |f|
      f.write("key = #{KEY}\nhmac-key = #{KEY}\n#{config}")
      f.close
      ips = nil
      Sparoid.stub(:auth, ->(*) { ips = Sparoid.send(:public_ips) }) do
        Sparoid::CLI.run(["send", "--config=#{f.path}", *args])
      end
      ips.map(&:to_s)
    end
  end
end
