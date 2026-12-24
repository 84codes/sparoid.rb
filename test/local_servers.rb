# frozen_string_literal: true

# Public IP services on localhost
module LocalServers
  # Responds with the IP of the client
  def with_http_server(address = "127.0.0.1") # rubocop:disable Metrics/AbcSize
    WebMock.allow_net_connect!
    server = TCPServer.new(address, 0)
    thread = Thread.new do
      loop do
        client = server.accept
        nil until client.gets == "\r\n"
        ip = client.remote_address.ip_address
        client.print "HTTP/1.1 200 OK\r\nContent-Length: #{ip.bytesize}\r\nConnection: close\r\n\r\n#{ip}"
        client.close
      end
    end
    yield server.addr[1]
  ensure
    thread&.kill
    server&.close
    WebMock.disable_net_connect!
  end

  # Responds to every query with the given record
  def with_dns_server(record, address = "127.0.0.1") # rubocop:disable Metrics/AbcSize
    queries = Queue.new
    server = UDPSocket.new(Addrinfo.ip(address).afamily)
    server.bind(address, 0)
    thread = Thread.new do
      loop do
        data, from = server.recvfrom(512)
        message = Resolv::DNS::Message.decode(data)
        name, type = message.question.first
        queries << [name.to_s, type]
        message.qr = 1
        message.add_answer(name, 0, record)
        server.send(message.encode, 0, from[3], from[1])
      end
    end
    yield server.addr[1], queries
  ensure
    thread&.kill
    server&.close
  end
end
