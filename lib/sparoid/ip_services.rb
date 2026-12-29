# frozen_string_literal: true

require "net/http"
require "resolv"
require "socket"
require "uri"

module Sparoid
  # Services that tell us our public IP, each given as a URI:
  #
  #   https://icanhazip.com                              HTTP(S), the response body is the IP
  #   dns://resolver1.opendns.com/myip.opendns.com       DNS, A/AAAA record at the given name server
  #   dns://ns1.google.com/o-o.myaddr.l.google.com?type=TXT
  #
  # A service is asked over IPv4 for the public IPv4 address, and over IPv6 for the public IPv6 address.
  module IPServices
    DEFAULT = %w[https://icanhazip.com https://checkip.amazonaws.com https://api64.ipify.org].freeze

    # Takes a list of URIs or already parsed services, or a string of comma separated URIs
    def self.parse(services)
      services = services.split(",").map(&:strip).reject(&:empty?) if services.is_a?(String)
      raise ArgumentError, "No public IP services given" if services.empty?

      services.map { |service| service.respond_to?(:lookup) ? service : build(service) }
    end

    def self.build(uri)
      parsed = URI(uri)
      raise ArgumentError, "Host missing in public IP service #{uri}" if parsed.hostname.to_s.empty?

      case parsed.scheme
      when "http", "https" then HTTPService.new(parsed)
      when "dns" then DNSService.new(parsed)
      else raise ArgumentError, "Unsupported public IP service #{uri}, use http://, https:// or dns://"
      end
    end
    private_class_method :build

    # The response body is the IP
    class HTTPService
      ANY_ADDRESS = { Socket::AF_INET => "0.0.0.0", Socket::AF_INET6 => "::" }.freeze

      def initialize(uri)
        @uri = uri
      end

      def lookup(family)
        response = client(family).get(@uri.request_uri)
        raise(ResolvError, "#{@uri} response: #{response.code}") unless response.is_a?(Net::HTTPSuccess)

        response.body.strip
      end

      private

      def client(family)
        http = Net::HTTP.new(@uri.hostname, @uri.port)
        http.use_ssl = @uri.scheme == "https"
        http.local_host = ANY_ADDRESS.fetch(family) # only connect over this address family
        http.open_timeout = 3
        http.read_timeout = 5
        http.max_retries = 0 # the next service is tried instead
        http
      end
    end

    # The IP is in a record at a specific name server, URI format as in RFC 4501
    class DNSService
      RECORDS = Resolv::DNS::Resource::IN
      ADDRESS_RECORDS = { Socket::AF_INET => RECORDS::A, Socket::AF_INET6 => RECORDS::AAAA }.freeze
      TIMEOUTS = [1, 2].freeze # seconds, one per attempt

      def initialize(uri)
        @server = uri.hostname
        @port = uri.port || 53
        @name = URI.decode_uri_component(uri.path.delete_prefix("/"))
        raise ArgumentError, "Name to look up missing in public IP service #{uri}" if @name.empty?

        @txt = txt?(uri)
      end

      def lookup(family)
        name = Resolv::DNS::Name.create("#{@name.chomp(".")}.") # absolute, ignore search domains
        Resolv::DNS.open(nameserver_port: name_servers(family)) do |dns|
          dns.timeouts = TIMEOUTS
          if @txt
            dns.getresource(name, RECORDS::TXT).data
          else
            dns.getresource(name, ADDRESS_RECORDS.fetch(family)).address.to_s
          end
        end
      end

      private

      def txt?(uri)
        case uri.query
        when nil then false
        when /\Atype=TXT\z/i then true
        else raise ArgumentError, "Unsupported query in public IP service #{uri}, only type=TXT is supported"
        end
      end

      def name_servers(family)
        Addrinfo.getaddrinfo(@server, @port, family, :DGRAM).map { |addr| [addr.ip_address, addr.ip_port] }
      end
    end
  end
end
