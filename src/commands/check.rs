use crate::dns::DNSResolve;
enum CheckError {
    Perm(String),
    Temp(String),
}

pub struct CheckCommand<R> {
    pub resolver: R,
    pub domain: String,
    pub source_ip: String,
    pub envelope_from: String,
}

impl<R> CheckCommand<R>
where
    R: DNSResolve,
{
    pub async fn execute(&self) {
        self.resolver.find_spf_record(&self.domain);
    }
}
