# SPAroid

Single Packet Authorization client implementation in Ruby, both a library and a CLI app. SPA sends a single encrypted and HMACed UDP package to a server, the server upon receiving it verifies and decrypts it and then executes a command, most often opening the firewall for the client that sent the package. This allows you to employ a reject-all firewall but open the firewall for e.g. SSH access. It's a first line of defence, in the case of 0-day attacks on SSH or similar.

## Installation

Add this line to your application's Gemfile:

```ruby
gem 'sparoid'
```

And then execute:

    $ bundle install

Or install it yourself as:

    $ gem install sparoid

## Usage

...

Can be used with OpenSSH's ProxyCommand/ProxyUseFdpass to send the packet before connecting, open the TCP connection and that pass that connection back to the SSH client.

```
Host *.example.com
  ProxyCommand sparoid connect %h %p
  ProxyUseFdpass yes
```

### Public IP lookup

The packet contains the public IP to open the firewall for. It's looked up with external services, tried in order until one answers. The default is `https://icanhazip.com`, `https://checkip.amazonaws.com` and `https://api64.ipify.org`.

Services are given as URIs, comma separated:

| URI | Lookup |
| --- | --- |
| `https://icanhazip.com` | HTTP(S), the response body is the IP |
| `dns://resolver1.opendns.com/myip.opendns.com` | A/AAAA record of `myip.opendns.com` at `resolver1.opendns.com` |
| `dns://ns1.google.com/o-o.myaddr.l.google.com?type=TXT` | TXT record |

Each service is asked over IPv4 for the IPv4 address and over IPv6 for the IPv6 address.

In order of precedence, the CLI uses:

1. `--ip-services=dns://resolver1.opendns.com/myip.opendns.com,https://icanhazip.com`
2. `ip-services = ...` in the config file (`~/.sparoid.ini`)
3. The environment variable `SPAROID_IP_SERVICES`

In the library, `SPAROID_IP_SERVICES` is used unless configured in code:

```ruby
Sparoid.ip_services = ["dns://resolver1.opendns.com/myip.opendns.com", "https://icanhazip.com"]
Sparoid::Instance.new(ip_services: ["https://icanhazip.com"]) # for this instance only
```

### Public IP refresh interval

A looked up public IP is reused for a number of seconds before it's looked up again, `0` disables the cache and looks it up for every knock.

| | Default | Cached in |
| --- | --- | --- |
| CLI and `Sparoid.auth` | 60 seconds | `/tmp/.sparoid_public_ip` (`SPAROID_CACHE_PATH`) |
| `Sparoid::Instance` | never refreshed, call `reset_public_ips` to do it | memory |

It's configured like the services: `--ip-refresh-interval=300`, `ip-refresh-interval = 300` in the config file, `SPAROID_IP_REFRESH_INTERVAL=300`, or in code:

```ruby
Sparoid.ip_refresh_interval = 300
Sparoid::Instance.new(ip_refresh_interval: 300) # for this instance only
```

If a refresh fails, `Sparoid::Instance` keeps the previous IPv4 or IPv6 address until the next refresh. A cached IP is reused even if the services are changed.

## Development

After checking out the repo, run `bin/setup` to install dependencies. Then, run `rake test` to run the tests. You can also run `bin/console` for an interactive prompt that will allow you to experiment.

To install this gem onto your local machine, run `bundle exec rake install`.

To release a new version:

1. Bump `Sparoid::VERSION` in `lib/sparoid/version.rb` and add an entry to `CHANGELOG.md`.
2. Open a PR with the bump, get it merged into `main`.
3. Push a tag matching the new version, e.g. `git tag v2.1.2 && git push origin v2.1.2`.

The `Release` GitHub Actions workflow then builds the gem and publishes it to [rubygems.org](https://rubygems.org) via OIDC trusted publishing — no API key required.

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/84codes/sparoid.rb.

## License

The gem is available as open source under the terms of the [MIT License](https://opensource.org/licenses/MIT).
