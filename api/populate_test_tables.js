import supabase from '../supabase.js';
import bcrypt from 'bcrypt';

// Precalculated test data for users
const testUsers = [
  {
    username: 'bob',
    email: 'bob@test.com',
    password: 'yourpassword',
    publickey: {"key_ops":[],"ext":true,"kty":"EC","x":"cD5DuFaPRyR_E1ov4ds_0gOAqRzTEF-wZgoy08qaxG8SBfjKX5hwEaRTM-DS0D6O","y":"OOiv6vCU4nQNNdnLgf4LeQO1EEdbMACbeNTwUCzzPh_wnRMhAQckEhyl13e2iilJ","crv":"P-384"},
    privatekey: {"key_ops":["deriveKey","deriveBits"],"ext":true,"kty":"EC","x":"cD5DuFaPRyR_E1ov4ds_0gOAqRzTEF-wZgoy08qaxG8SBfjKX5hwEaRTM-DS0D6O","y":"OOiv6vCU4nQNNdnLgf4LeQO1EEdbMACbeNTwUCzzPh_wnRMhAQckEhyl13e2iilJ","crv":"P-384","d":"jvSTlSvfBwrKsyttgNwPAxXQMVwWxFTGX8J7Nz13HCIf0IeYur5Tg6pN_-zKwGZz"},
    certificate: {"username":"bob","pub_key":{"key_ops":[],"ext":true,"kty":"EC","x":"cD5DuFaPRyR_E1ov4ds_0gOAqRzTEF-wZgoy08qaxG8SBfjKX5hwEaRTM-DS0D6O","y":"OOiv6vCU4nQNNdnLgf4LeQO1EEdbMACbeNTwUCzzPh_wnRMhAQckEhyl13e2iilJ","crv":"P-384"},"signature":"HSye+9+rMXGHUpOtBwr8IG9fy/bpxyCaxH+gsnhjN9yNO2C4zliYK7m6ITeTo4xTXZ4tkEAvv3GM+HY5wDRuQYu9GUI+9Ry6hC3KCF3EDTaozUmmAPkWVc+p+VL/JBvs"}
  },
  {
    username: 'alice',
    email: 'alice@test.com',
    password: 'yourpassword',
    publickey: {"key_ops":[],"ext":true,"kty":"EC","x":"IRRiT-9_osy7MSRYbiguW52jXZHA0wP1tyRi6rXZcCVJuIx72PozDqpD49E8eICd","y":"XQ-dCn3idXvWhct3-JAu7R0Fe0a1fROaMU-VBt6q7wZof4UcMsn5Undlhe3ykSpz","crv":"P-384"},
    privatekey: {"key_ops":["deriveKey","deriveBits"],"ext":true,"kty":"EC","x":"IRRiT-9_osy7MSRYbiguW52jXZHA0wP1tyRi6rXZcCVJuIx72PozDqpD49E8eICd","y":"XQ-dCn3idXvWhct3-JAu7R0Fe0a1fROaMU-VBt6q7wZof4UcMsn5Undlhe3ykSpz","crv":"P-384","d":"UitbzGptd8UuMEexhrgwYd52uwNLa-B5igXx0u_-ECuxw3eZ1e0j9XJByUflTil5"},
    certificate: {"username":"alice","pub_key":{"key_ops":[],"ext":true,"kty":"EC","x":"IRRiT-9_osy7MSRYbiguW52jXZHA0wP1tyRi6rXZcCVJuIx72PozDqpD49E8eICd","y":"XQ-dCn3idXvWhct3-JAu7R0Fe0a1fROaMU-VBt6q7wZof4UcMsn5Undlhe3ykSpz","crv":"P-384"},"signature":"SkqnUaaix+QV9xqbCSrls3gCnD5EWHgBsEVXZ6LGvXY73nd4aZ9O/IaFovKks1xMbM8qMyuMN+DeuhEPF72C/bWIYnMmE4tF51+YcR3vZ7WQ2dgHh5RyS/JsbaFqlwfi"}
  },
  {
    username: 'eve',
    email: 'eve@test.com',
    password: 'yourpassword',
    publickey: {"key_ops":[],"ext":true,"kty":"EC","x":"b22_QZCLtTSCWO0d1BQWMef6-JwWBobccyTzAZURL_9UYF5bzrhPzGhS4VySf9Wm","y":"NUzcgzQaUgg0rrticnchD3_cfLFmcRGH99JJP0ppZk57DJQXWTq9pjADCwEj9IUX","crv":"P-384"},
    privatekey: {"key_ops":["deriveKey","deriveBits"],"ext":true,"kty":"EC","x":"b22_QZCLtTSCWO0d1BQWMef6-JwWBobccyTzAZURL_9UYF5bzrhPzGhS4VySf9Wm","y":"NUzcgzQaUgg0rrticnchD3_cfLFmcRGH99JJP0ppZk57DJQXWTq9pjADCwEj9IUX","crv":"P-384","d":"7tTWV0qlaCPFmz3fUbsufyk310mozvoByGSLm5vdNXvkdf7G1Kn4rdaaVcjjdlgq"},
    certificate: {"username":"eve","pub_key":{"key_ops":[],"ext":true,"kty":"EC","x":"b22_QZCLtTSCWO0d1BQWMef6-JwWBobccyTzAZURL_9UYF5bzrhPzGhS4VySf9Wm","y":"NUzcgzQaUgg0rrticnchD3_cfLFmcRGH99JJP0ppZk57DJQXWTq9pjADCwEj9IUX","crv":"P-384"},"signature":"KQ82Ymq6chOUnVpmOkCR7EhsS0dmstt136nUJ9JJGezFwnK276x1A3kUku/l1QZj5/CywZCsaoNuqJS5gd1BdRK+kk4easKC87AlT1GYk2k0n8wxVSFRtnjYcdd3+k5+"}
  },
  {
    username: 'ca',
    email: 'ca@test.com',
    password: 'yourpassword',
    publickey: {"key_ops":["verify"],"ext":true,"kty":"EC","x":"CuA8d661yq14WlbSA-aY8D0Hxk9NHORLUdHMC_0DMwHt4hNLkp74NhVoAuhp1vnl","y":"y761SYetjxl1dbykVpS5eM8rFz9dwo6GdXI54y9t_k1wPEJY4pwr30yhTf7i954a","crv":"P-384"},
    privatekey: {"key_ops":["sign"],"ext":true,"kty":"EC","x":"CuA8d661yq14WlbSA-aY8D0Hxk9NHORLUdHMC_0DMwHt4hNLkp74NhVoAuhp1vnl","y":"y761SYetjxl1dbykVpS5eM8rFz9dwo6GdXI54y9t_k1wPEJY4pwr30yhTf7i954a","crv":"P-384","d":"kMwf8EFQs869JLRgLkWTia6xH6qbacNKGLP44tPkdLdyZVKG9ZP3rW3OlOJS-XuU"},
    certificate: null
  }
];

// Precalculated test data for messages
const testMessages = [
  // Add message objects here as needed
];

async function populateTestTables() {
  // 1. Create user_test table
  await supabase.rpc('create_user_test_table'); // You may need to create this table manually in SQL if not using RPC

  // 2. Create message_test table
  await supabase.rpc('create_message_test_table'); // You may need to create this table manually in SQL if not using RPC

  // 3. Hash passwords and insert users
  for (const user of testUsers) {
    const hashedPassword = await bcrypt.hash(user.password, 10);
    await supabase.from('user_test').insert({
      username: user.username,
      email: user.email,
      password: hashedPassword,
      publickey: JSON.stringify(user.publickey),
      privatekey: JSON.stringify(user.privatekey),
      certificate: JSON.stringify(user.certificate)
    });
  }

  // 4. Insert messages
  for (const msg of testMessages) {
    await supabase.from('message_test').insert(msg);
  }

  console.log('Test tables populated.');
}

populateTestTables();
