# frozen_string_literal: true

require_relative "sparoid/version"
require_relative "sparoid/ip_services"
require "socket"
require "io/nonblock"
require "openssl"
require "resolv"

# Single Packet Authorisation client
module Sparoid # rubocop:disable Metrics/ModuleLength
  extend self

  SPAROID_CACHE_PATH = ENV.fetch("SPAROID_CACHE_PATH", "/tmp/.sparoid_public_ip")

  DEFAULT_IP_REFRESH_INTERVAL = 60

  GOOGLE_DNS_V6 = ["2001:4860:4860::8888", 53].freeze

  class << self
    # Services to look up the public IP with, tried in order. See Sparoid::IPServices for the format.
    # nil restores the default: SPAROID_IP_SERVICES if set, otherwise IPServices::DEFAULT
    def ip_services=(uris)
      @ip_services = uris && IPServices.parse(uris)
    end

    def ip_services
      @ip_services || IPServices.parse(ENV["SPAROID_IP_SERVICES"] || IPServices::DEFAULT)
    end

    # Seconds to reuse a looked up public IP, 0 disables the cache and looks it up for every knock.
    # nil restores the default: SPAROID_IP_REFRESH_INTERVAL if set, otherwise
    # DEFAULT_IP_REFRESH_INTERVAL for Sparoid.auth, and never refresh for Sparoid::Instance
    def ip_refresh_interval=(seconds)
      @ip_refresh_interval = parse_interval(seconds)
    end

    def ip_refresh_interval
      @ip_refresh_interval || parse_interval(ENV.fetch("SPAROID_IP_REFRESH_INTERVAL", nil))
    end

    def parse_interval(seconds)
      return if seconds.nil?

      interval = Float(seconds, exception: false)
      raise ArgumentError, "Invalid IP refresh interval #{seconds.inspect}" unless interval && interval >= 0

      interval
    end
  end

  # Send an authorization packet
  def auth(key, hmac_key, host, port, open_for_ip: nil)
    addrs = resolve_ip_addresses(host, port)
    ips = knock_ips(open_for_ip)
    errors = []
    successful_addrs = addrs.filter_map do |addr|
      sendmsg(addr, generate_packets(key, hmac_key, ips))
      addr
    rescue SystemCallError => e
      errors << "#{addr.ip_address}: #{e.message}"
      nil
    end

    raise Error, "Sparoid failed to send to any address for #{host}: #{errors.join("; ")}" if successful_addrs.empty?

    # wait some time for the server to actually open the port
    # if we don't wait the next SYN package will be dropped
    # and it have to be redelivered, adding 1 second delay
    sleep 0.02

    successful_addrs
  end

  # Generate new aes and hmac keys, print to stdout
  def keygen
    cipher = OpenSSL::Cipher.new("aes-256-cbc")
    key = cipher.random_key.unpack1("H*")
    hmac_key = OpenSSL::Random.random_bytes(32).unpack1("H*")
    puts "key = #{key}"
    puts "hmac-key = #{hmac_key}"
  end

  # Connect to a TCP server and pass the FD to the parent
  def fdpass(addrs, port, connect_timeout: 10) # rubocop:disable Metrics/AbcSize,Metrics/CyclomaticComplexity,Metrics/PerceivedComplexity
    # try connect to all IPs; skip addrs that fail synchronously (e.g. no route)
    viable_addrs = []
    sockets = addrs.filter_map do |addr|
      s = Socket.new(addr.afamily, Socket::SOCK_STREAM)
      s.connect_nonblock(Socket.sockaddr_in(port, addr.ip_address), exception: false)
      viable_addrs << addr
      s
    rescue Errno::EHOSTUNREACH, Errno::ENETUNREACH, Errno::ECONNREFUSED => e
      warn "Sparoid: skip #{addr.ip_address}: #{e.message}"
      s&.close
      nil
    end
    # wait for any socket to be connected
    until sockets.empty?
      _, writeable, errors = IO.select(nil, sockets, nil, connect_timeout) || break
      errors.each { |s| sockets.delete(s) }
      writeable.each do |s|
        idx = sockets.index(s)
        sockets.delete_at(idx) # don't retry this socket again
        addr = viable_addrs.delete_at(idx) # find the IP for the socket
        begin
          s.connect_nonblock(Socket.sockaddr_in(port, addr.ip_address)) # check for errors
        rescue Errno::EISCONN
          # already connected, continue
        rescue SystemCallError
          next # skip connection errors, hopefully at least one succeeds
        end
        # pass the connected FD to the parent process over STDOUT
        Socket.for_fd(1).sendmsg "\0", 0, nil, Socket::AncillaryData.unix_rights(s)
        exit 0 # exit as fast as possible so that other sockets don't connect
      end
    end
    exit 1 # all connections failed
  end

  private

  def knock_ips(open_for_ip)
    return [string_to_ip(open_for_ip)] if open_for_ip

    ips = cached_public_ips
    native_ipv6 = public_ipv6_by_udp
    if native_ipv6
      ips = ips.grep_v(Resolv::IPv6)
      ips << Resolv::IPv6.create(native_ipv6)
    end
    raise PublicIPError, "Sparoid could not resolve a public IP to knock from" if ips.empty?

    ips
  end

  def generate_packets(key, hmac_key, ips)
    generate_messages(ips).map { |message| prefix_hmac(hmac_key, encrypt(key, message)) }
  end

  def generate_messages(ips)
    ips.map { |ip| message(ip) }
  end

  def sendmsg(addr, data)
    socket = UDPSocket.new(addr.afamily)
    socket.nonblock = false
    data.each do |packet|
      socket.sendmsg packet, 0, addr
    end
  ensure
    socket&.close
  end

  def encrypt(key, data)
    key = [key].pack("H*") # hexstring to bytes
    raise ArgumentError, "Key must be 32 bytes hex encoded" if key.bytesize != 32

    cipher = OpenSSL::Cipher.new("aes-256-cbc")
    cipher.encrypt
    iv = cipher.random_iv
    cipher.key = key
    cipher.iv = iv
    output = iv
    output << cipher.update(data)
    output << cipher.final
  end

  def prefix_hmac(hmac_key, data)
    hmac_key = [hmac_key].pack("H*") # hexstring to bytes
    raise ArgumentError, "HMAC key must be 32 bytes hex encoded" if hmac_key.bytesize != 32

    hmac = OpenSSL::HMAC.digest("SHA256", hmac_key, data)
    hmac + data
  end

  # Message format: version(4) + timestamp(8) + nonce(16) + ip(4 or 16)
  # https://github.com/84codes/sparoid/blob/main/src/message.cr
  def message(ip)
    version = 1
    ts = (Time.now.utc.to_f * 1000).floor
    nounce = OpenSSL::Random.random_bytes(16)
    [version, ts, nounce, ip.address].pack("N q> a16 a*")
  end

  def cached_public_ips
    return public_ips if file_refresh_interval.zero?

    public_ips_from_file
  end

  def file_refresh_interval
    Sparoid.ip_refresh_interval || DEFAULT_IP_REFRESH_INTERVAL
  end

  def public_ips_from_file
    if up_to_date_cache?
      read_cache
    else
      write_cache
    end
  rescue StandardError => e
    warn "Sparoid: #{e.inspect}"
    public_ips
  end

  def up_to_date_cache?
    return false if File.empty?(SPAROID_CACHE_PATH)

    mtime = File.mtime(SPAROID_CACHE_PATH)
    (0...file_refresh_interval).cover?(Time.now - mtime)
  rescue Errno::ENOENT
    false
  end

  def read_cache
    File.open(SPAROID_CACHE_PATH, "r") do |f|
      f.flock(File::LOCK_SH)
      parse_cache(f)
    end
  rescue ArgumentError => e
    return write_cache if /cannot interpret as IPv4 address/.match?(e.message)

    raise e
  end

  def parse_cache(file)
    file.readlines(chomp: true).map { |line| string_to_ip(line) }
  end

  def write_cache
    File.open(SPAROID_CACHE_PATH, File::RDWR | File::CREAT, 0o0644) do |f|
      f.flock(File::LOCK_EX)
      # another sparoid process may have refreshed the cache while we waited for the lock
      return parse_cache(f) if up_to_date_cache?

      ips = public_ips
      if ips.empty?
        warn "Sparoid: Failed to retrieve public IPs"
        return ips
      end
      f.truncate(0)
      f.rewind
      ips.each do |ip|
        f.puts ip.to_s
      end
      ips
    end
  end

  def ip_services
    Sparoid.ip_services
  end

  def public_ips
    services = ip_services
    threads = [
      Thread.new { public_ip(services, Socket::AF_INET6, Resolv::IPv6) },
      Thread.new { public_ip(services, Socket::AF_INET, Resolv::IPv4) }
    ]
    threads.filter_map(&:value)
  ensure
    threads&.each(&:kill) # if we are interrupted
  end

  # Ask one service at a time, the next one only if the previous failed
  def public_ip(services, family, ip_class)
    services.each do |service|
      ip = string_to_ip(service.lookup(family))
      return ip if ip.is_a?(ip_class) && (ip.is_a?(Resolv::IPv4) || global_ipv6?(Addrinfo.ip(ip.to_s)))
    rescue StandardError
      next
    end
    nil
  end

  def string_to_ip(ip)
    case ip
    when Resolv::IPv4::Regex
      Resolv::IPv4.create(ip)
    when Resolv::IPv6::Regex
      Resolv::IPv6.create(ip)
    else
      raise ArgumentError, "Unsupported IP format #{ip}"
    end
  end

  def resolve_ip_addresses(host, port)
    addresses = Addrinfo.getaddrinfo(host, port)
    raise(ResolvError, "Sparoid failed to resolv #{host}") if addresses.empty?

    addresses.select { |addr| addr.socktype == Socket::SOCK_DGRAM }
  rescue SocketError
    raise(ResolvError, "Sparoid failed to resolv #{host}")
  end

  # Get the public IPv6 address by asking the OS which source address
  # it would use to reach a well-known IPv6 destination.
  # Returns nil if no global IPv6 address is available.
  def public_ipv6_by_udp
    socket = UDPSocket.new(Socket::AF_INET6)
    socket.connect(*GOOGLE_DNS_V6)
    addr = socket.local_address
    return addr.ip_address if global_ipv6?(addr)

    nil
  rescue StandardError
    nil
  ensure
    socket&.close
  end

  def global_ipv6?(addr)
    !(addr.ipv6_loopback? || addr.ipv6_linklocal? || addr.ipv6_unspecified? ||
      addr.ipv6_sitelocal? || addr.ipv6_multicast? || addr.ipv6_v4mapped? ||
      addr.ip_address.start_with?("fd", "fc"))
  end

  class Error < StandardError; end

  class ResolvError < Error; end

  class PublicIPError < Error; end

  # Instance of SPAroid that keeps its public IP in memory, by default until reset_public_ips
  class Instance
    include Sparoid

    def initialize(ip_services: nil, ip_refresh_interval: nil)
      @ip_services = ip_services && IPServices.parse(ip_services)
      @ip_refresh_interval = Sparoid.parse_interval(ip_refresh_interval)
      @resolve_mutex = Mutex.new
      @public_ips = []
    end

    def cached_public_ips
      return public_ips if ip_refresh_interval&.zero?

      @resolve_mutex.synchronize do
        refresh_public_ips unless fresh_public_ips?
        @public_ips
      end
    end

    # Forget the cached public IPs so the next knock resolves them again.
    # Call it when a connection after a knock fails, in case the public IP changed.
    def reset_public_ips
      @resolve_mutex.synchronize { @public_ips = [] }
    end

    private

    def ip_services
      @ip_services || super
    end

    def ip_refresh_interval
      @ip_refresh_interval || Sparoid.ip_refresh_interval
    end

    def fresh_public_ips?
      return false if @public_ips.empty?

      interval = ip_refresh_interval
      interval.nil? || monotonic_time - @refreshed_at < interval
    end

    # Keeps the previous IPv4 or IPv6 address if the lookup of it fails, it's most
    # likely still correct, and doesn't try again until the next refresh
    def refresh_public_ips
      ips = public_ips
      warn "Sparoid: Failed to retrieve public IPs" if ips.empty?
      @refreshed_at = monotonic_time
      @public_ips = (@public_ips + ips).to_h { |ip| [ip.class, ip] }.values
    end

    def monotonic_time
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
