//! Joint proofs over TCP. The meters run in their own process with one connection
//! per meter, so that the gateway receives only the messages of the protocol.
//! Loopback has no delay of its own; the meters add half of the round-trip time
//! before they work on a message and half of it before they answer.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use bulletproofs::range_proof_mpc::{dealer::Dealer, party::Party};
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{de::DeserializeOwned, Serialize};

use crate::range::{self, Gens, LABEL};

const N: usize = 64;
const JOINT: u8 = 1;
const ALONE: u8 = 2;

/// Plain concatenation of all bytes. The number of values is known in advance (`N`),
/// so messages need no length fields and have exactly the size given in the paper.
mod wire {
    use serde::de::{DeserializeSeed, SeqAccess, Visitor};
    use serde::ser::{self, Impossible, Serialize};

    pub type Error = serde::de::value::Error;

    fn other<T>() -> Result<T, Error> {
        Err(ser::Error::custom("type not used in these messages"))
    }

    pub struct Out<'a>(pub &'a mut Vec<u8>);

    macro_rules! refuse {
        ($($f:ident($t:ty)),*) => { $(fn $f(self, _: $t) -> Result<(), Error> { other() })* };
    }

    impl<'a> ser::Serializer for Out<'a> {
        type Ok = ();
        type Error = Error;
        type SerializeSeq = Out<'a>;
        type SerializeTuple = Out<'a>;
        type SerializeTupleStruct = Impossible<(), Error>;
        type SerializeTupleVariant = Impossible<(), Error>;
        type SerializeMap = Impossible<(), Error>;
        type SerializeStruct = Out<'a>;
        type SerializeStructVariant = Impossible<(), Error>;

        fn serialize_u8(self, v: u8) -> Result<(), Error> {
            self.0.push(v);
            Ok(())
        }
        fn serialize_bytes(self, v: &[u8]) -> Result<(), Error> {
            self.0.extend_from_slice(v);
            Ok(())
        }
        refuse!(serialize_bool(bool), serialize_i8(i8), serialize_i16(i16), serialize_i32(i32),
                serialize_i64(i64), serialize_u16(u16), serialize_u32(u32), serialize_u64(u64),
                serialize_f32(f32), serialize_f64(f64), serialize_char(char), serialize_str(&str),
                serialize_unit_struct(&'static str));
        fn serialize_none(self) -> Result<(), Error> {
            other()
        }
        fn serialize_unit(self) -> Result<(), Error> {
            other()
        }
        fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<(), Error> {
            other()
        }
        fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), Error> {
            other()
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, v: &T) -> Result<(), Error> {
            v.serialize(self)
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self, _: &'static str, _: u32, _: &'static str, _: &T,
        ) -> Result<(), Error> {
            other()
        }
        fn serialize_seq(self, _: Option<usize>) -> Result<Self, Error> {
            Ok(self)
        }
        fn serialize_tuple(self, _: usize) -> Result<Self, Error> {
            Ok(self)
        }
        fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Impossible<(), Error>, Error> {
            other()
        }
        fn serialize_tuple_variant(
            self, _: &'static str, _: u32, _: &'static str, _: usize,
        ) -> Result<Impossible<(), Error>, Error> {
            other()
        }
        fn serialize_map(self, _: Option<usize>) -> Result<Impossible<(), Error>, Error> {
            other()
        }
        fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self, Error> {
            Ok(self)
        }
        fn serialize_struct_variant(
            self, _: &'static str, _: u32, _: &'static str, _: usize,
        ) -> Result<Impossible<(), Error>, Error> {
            other()
        }
    }

    impl ser::SerializeSeq for Out<'_> {
        type Ok = ();
        type Error = Error;
        fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Error> {
            v.serialize(Out(self.0))
        }
        fn end(self) -> Result<(), Error> {
            Ok(())
        }
    }

    impl ser::SerializeTuple for Out<'_> {
        type Ok = ();
        type Error = Error;
        fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Error> {
            v.serialize(Out(self.0))
        }
        fn end(self) -> Result<(), Error> {
            Ok(())
        }
    }

    impl ser::SerializeStruct for Out<'_> {
        type Ok = ();
        type Error = Error;
        fn serialize_field<T: ?Sized + Serialize>(&mut self, _: &'static str, v: &T) -> Result<(), Error> {
            v.serialize(Out(self.0))
        }
        fn end(self) -> Result<(), Error> {
            Ok(())
        }
    }

    /// Reads the fields in the order in which `Out` wrote them.
    pub struct In<'a, 'b>(pub &'a mut &'b [u8]);

    struct Items<'a, 'b>(&'a mut &'b [u8], usize);

    impl<'de> SeqAccess<'de> for Items<'_, '_> {
        type Error = Error;
        fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, s: T) -> Result<Option<T::Value>, Error> {
            if self.1 == 0 {
                return Ok(None);
            }
            self.1 -= 1;
            s.deserialize(In(self.0)).map(Some)
        }
    }

    impl<'de> serde::Deserializer<'de> for In<'_, '_> {
        type Error = Error;
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Error> {
            other()
        }
        fn deserialize_u8<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Error> {
            let Some((first, rest)) = self.0.split_first() else {
                return Err(ser::Error::custom("message too short"));
            };
            *self.0 = rest;
            v.visit_u8(*first)
        }
        fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Error> {
            v.visit_seq(Items(self.0, super::N))
        }
        fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, Error> {
            v.visit_seq(Items(self.0, len))
        }
        fn deserialize_struct<V: Visitor<'de>>(
            self, _: &'static str, f: &'static [&'static str], v: V,
        ) -> Result<V::Value, Error> {
            v.visit_seq(Items(self.0, f.len()))
        }
        fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Error> {
            v.visit_newtype_struct(self)
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 u16 u32 u64 f32 f64 char str string bytes byte_buf option unit
            unit_struct tuple_struct map enum identifier ignored_any
        }
    }
}

fn encode<T: Serialize>(x: &T) -> Vec<u8> {
    let mut out = vec![];
    x.serialize(wire::Out(&mut out)).expect("encode");
    out
}

fn decode<T: DeserializeOwned>(mut b: &[u8]) -> Option<T> {
    let x = T::deserialize(wire::In(&mut b)).ok()?;
    b.is_empty().then_some(x)
}

fn get(s: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut b = vec![0; len];
    s.read_exact(&mut b).expect("receive");
    b
}

/// Gateway side: one connection per meter and a count of the received bytes.
pub struct Gateway {
    meters: Vec<TcpStream>,
    pub received: usize,
}

impl Gateway {
    /// Starts `exe meters <port> <count> <seed>` and waits for all meters.
    pub fn start(exe: &std::path::Path, count: usize, seed: u64) -> (Gateway, std::process::Child) {
        let door = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = door.local_addr().expect("address").port();
        let args = [port.to_string(), count.to_string(), seed.to_string()];
        let child = std::process::Command::new(exe).arg("meters").args(args).spawn().expect("meters");
        let mut meters: Vec<Option<TcpStream>> = (0..count).map(|_| None).collect();
        for _ in 0..count {
            let (mut s, _) = door.accept().expect("accept");
            s.set_nodelay(true).expect("nodelay");
            let i = u16::from_le_bytes(get(&mut s, 2).try_into().unwrap());
            meters[i as usize] = Some(s);
        }
        (Gateway { meters: meters.into_iter().map(|s| s.expect("meter")).collect(), received: 0 }, child)
    }

    pub fn stop(mut self) {
        self.ask(0, Duration::ZERO, 1);
    }

    fn ask(&mut self, mode: u8, rtt: Duration, k: usize) {
        let ms = (rtt.as_millis() as u16).to_le_bytes();
        for (i, s) in self.meters.iter_mut().enumerate() {
            s.write_all(&[mode, ms[0], ms[1], (i % k) as u8]).expect("send");
        }
    }

    fn collect<T: DeserializeOwned>(&mut self, len: usize) -> Vec<T> {
        self.received += len * self.meters.len();
        self.meters.iter_mut().map(|s| decode(&get(s, len)).expect("message")).collect()
    }

    fn tell<T: Serialize>(&mut self, k: usize, answers: &[T]) {
        for (group, a) in self.meters.chunks_mut(k).zip(answers) {
            let b = encode(a);
            group.iter_mut().for_each(|s| s.write_all(&b).expect("send"));
        }
    }

    /// All groups of `k` meters make their proofs at the same time, so the number of
    /// round trips does not depend on the number of groups. Every proof is checked.
    pub fn joint(&mut self, gens: &Gens, k: usize, rtt: Duration, rng: &mut ChaCha20Rng) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        self.received = 0;
        self.ask(JOINT, rtt, k);
        let mut t: Vec<_> = (0..self.meters.len() / k).map(|_| Transcript::new(LABEL)).collect();
        let bits = self.collect(32 * 3);
        let commitments = bits
            .chunks(k)
            .map(|g| g.iter().flat_map(|b| encode(b)[..32].to_vec()).collect())
            .collect();
        let (d, yz): (Vec<_>, Vec<_>) = t
            .iter_mut()
            .zip(bits.chunks(k))
            .map(|(t, b)| {
                let d = Dealer::new(&gens.bp, &gens.pc, t, N, k).expect("dealer");
                d.receive_bit_commitments(b.to_vec()).expect("bits")
            })
            .unzip();
        self.tell(k, &yz);
        let polys = self.collect(32 * 2);
        let (d, x): (Vec<_>, Vec<_>) = d
            .into_iter()
            .zip(polys.chunks(k))
            .map(|(d, p)| d.receive_poly_commitments(p.to_vec()).expect("polynomials"))
            .unzip();
        self.tell(k, &x);
        let shares = self.collect(32 * (3 + 2 * N));
        let proofs = d
            .into_iter()
            .zip(shares.chunks(k))
            .map(|(d, s)| d.receive_shares_with_rng(s, rng).expect("valid shares").to_bytes())
            .collect();
        (commitments, proofs)
    }

    /// Every meter proves its value alone and sends one message. The proofs are batch verified.
    pub fn alone(&mut self, gens: &Gens, rtt: Duration, rng: &mut ChaCha20Rng) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        self.received = 0;
        self.ask(ALONE, rtt, 1);
        let len = 32 + range::proof_len(N, 1);
        self.received += len * self.meters.len();
        let (c, p): (Vec<_>, Vec<_>) = self
            .meters
            .iter_mut()
            .map(|s| {
                let mut c = get(s, len);
                let p = c.split_off(32);
                (c, p)
            })
            .unzip();
        let items: Vec<(&[u8], &[u8])> = c.iter().zip(&p).map(|(c, p)| (&c[..], &p[..])).collect();
        assert!(range::verify_batch(gens, &items, N, 1, rng));
        (c, p)
    }
}

/// The process of the meters: `threads` threads serve all connections.
pub fn meters(port: u16, count: usize, seed: u64, threads: usize) {
    let gens = Gens::new(8);
    std::thread::scope(|scope| {
        for t in 0..threads {
            let gens = &gens;
            scope.spawn(move || {
                let mut rng = ChaCha20Rng::seed_from_u64(seed ^ (t as u64 + 1) << 32);
                let mut mine: Vec<TcpStream> = (t..count)
                    .step_by(threads)
                    .map(|i| {
                        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
                        s.set_nodelay(true).expect("nodelay");
                        s.write_all(&(i as u16).to_le_bytes()).expect("send");
                        s
                    })
                    .collect();
                while serve(gens, &mut mine, &mut rng) {}
            });
        }
    });
}

fn wait(d: Duration) {
    let end = Instant::now() + d;
    if d > Duration::from_millis(3) {
        std::thread::sleep(d - Duration::from_millis(2));
    }
    while Instant::now() < end {
        std::hint::spin_loop();
    }
}

fn serve(gens: &Gens, mine: &mut [TcpStream], rng: &mut ChaCha20Rng) -> bool {
    let read = |mine: &mut [TcpStream], len| mine.iter_mut().map(|s| get(s, len)).collect::<Vec<_>>();
    let send = |mine: &mut [TcpStream], b: Vec<Vec<u8>>| {
        for (s, b) in mine.iter_mut().zip(b) {
            s.write_all(&b).expect("send");
        }
    };
    let ask = read(mine, 4);
    let mode = ask[0][0];
    if mode == 0 {
        return false;
    }
    let half = Duration::from_millis(u16::from_le_bytes([ask[0][1], ask[0][2]]) as u64) / 2;
    wait(half);
    let secrets: Vec<(u64, Scalar)> = mine.iter().map(|_| (rng.gen(), Scalar::random(rng))).collect();
    if mode == ALONE {
        let out = secrets
            .iter()
            .map(|(v, r)| {
                let (c, p) = range::prove(gens, &[*v], &[*r], N, rng);
                [c, p].concat()
            })
            .collect();
        wait(half);
        send(mine, out);
        return true;
    }
    let (p, out): (Vec<_>, Vec<_>) = secrets
        .iter()
        .zip(&ask)
        .map(|((v, r), a)| {
            let p = Party::new(&gens.bp, &gens.pc, *v, *r, N).expect("party");
            let (p, b) = p.assign_position_with_rng(a[3] as usize, rng).expect("position");
            (p, encode(&b))
        })
        .unzip();
    wait(half);
    send(mine, out);
    let yz = read(mine, 64);
    wait(half);
    let (p, out): (Vec<_>, Vec<_>) = p
        .into_iter()
        .zip(&yz)
        .map(|(p, c)| {
            let (p, t) = p.apply_challenge_with_rng(&decode(c).expect("challenge"), rng);
            (p, encode(&t))
        })
        .unzip();
    wait(half);
    send(mine, out);
    let x = read(mine, 32);
    wait(half);
    let out = p
        .into_iter()
        .zip(&x)
        .map(|(p, c)| encode(&p.apply_challenge(&decode(c).expect("challenge")).expect("share")))
        .collect();
    wait(half);
    send(mine, out);
    true
}
